//! Lane B2 part 2's tests: the runners on a stand-in host.
//!
//! What the stand-in copies (rules 9.12): `launchctl bootout` of something
//! not loaded prints "No such process" (V by run, `acctB0_runs2.md:232`,
//! B0 step 19's cleanup; its exit code was not recorded, so the stand-in's
//! 3 is I and the runner reads any non-zero exit the same way);
//! `sysadminctl -deleteUser` prints the lines of `acctB0_runs2.md:268`
//! (V by run); `security show-keychain-info` on the locked keychain exits
//! 36 and `default-keychain -d user` prints the path in double quotes
//! (V by run, `acctB0_runs.md:99-102`, R4c, and line 19); `test ! -e`
//! exits 0 when nothing is there and 1 otherwise (POSIX). Folders and
//! files are a map, not a disk.
//!
//! M1-1: `sysadminctl -addUser` and `-deleteUser`, `dscl . -read`,
//! `pwpolicy` and `dsmemberutil` answer as they did on macOS 26.7.2 under
//! the Mac's password policy `.{4,}+` (CI run 47678414012, job `m11-probe`).

use super::super::{
    UninstallSpec, PF_ANCHOR, PF_ANCHOR_FILE, PF_DAEMON_LABEL, PF_DAEMON_PLIST, PF_TOKEN_FILE,
};
use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct Stub {
    pub(crate) stat: BTreeMap<String, Stat>,
    pub(crate) files: BTreeMap<String, String>,
    /// Every command, as `root: argv` or `<uid>: argv`, with `stdin` noted.
    pub(crate) calls: Vec<String>,
    stdins: Vec<String>,
    /// argv joined by spaces → (code, out), for commands other than
    /// `rm` and `test`, whose answers follow the map.
    replies: BTreeMap<String, (i32, String)>,
    /// The directory's users (name → uid, RealName) and groups, as
    /// `dscl . -read` answers them (part 3; the output's shape is I, see
    /// [`dscl_user`]).
    pub(crate) users: BTreeMap<String, (u32, String)>,
    pub(crate) groups: std::collections::BTreeSet<String>,
    /// Fix 1a (review 1 L2): how many of [`Host::lock`]'s guards are alive,
    /// and each write with whether one was.
    pub(crate) held: std::rc::Rc<std::cell::Cell<u32>>,
    pub(crate) writes: Vec<(String, bool)>,
    /// M1-1: the rest of each made user's record (gid, home, shell), and
    /// the users `pwpolicy -disableuser` turned off.
    made: BTreeMap<String, (String, String, String)>,
    disabled: std::collections::BTreeSet<String>,
    /// M1-1's review, R1: pf as the kernel has it (the references held, on
    /// while there is one; derm's anchor as last loaded), what the daemon's
    /// line leaves in the token file when it fails, and the waits asked for.
    pub(crate) pf_refs: Vec<String>,
    pf_rules: String,
    pf_daemon_prints: Option<String>,
    pauses: u32,
    /// G2a item 5 (review M1): paths whose `lstat` fails with this error
    /// (as root's does behind Full Disk Access). [`Host::lstat`] answers
    /// `None` for them, as `SystemHost::lstat`'s `.ok()?` does;
    /// [`Host::lstat_checked`] and [`Host::list_dir`] answer the error.
    pub(crate) denied: BTreeMap<String, String>,
    /// G2a line 2 (M1-5): every command and every write of derm's own, in
    /// one list, in the order they were made.
    pub(crate) acts: Vec<String>,
    /// Paths nothing can change, each with the system's words: a write to
    /// one and an `rm` of one fail, and nothing goes.
    pub(crate) refused: BTreeMap<String, String>,
}

/// The token the stand-in's LaunchDaemon gets.
const PF_TOKEN: &str = "9941715821290441041";

/// What `pfctl -a com.apple/derm-agents -s rules` prints for `uids` and
/// `gid` (V by run, macOS 26.7.2, CI run 47683178483, uids 601 and 602).
pub(crate) fn pf_rules_shown(uids: &[u32], gid: u32) -> String {
    let users = || uids.iter().map(|u| format!("user = {u}"));
    let group = || std::iter::once(format!("group = {gid}"));
    let mut out = String::new();
    for who in [users().collect::<Vec<_>>(), group().collect()] {
        for (proto, tail) in [("tcp", " flags S/SA keep state"), ("udp", " keep state")] {
            for (af, to) in [("inet", "127.0.0.0/8"), ("inet6", "::1")] {
                for w in &who {
                    out.push_str(&format!(
                        "pass out quick {af} proto {proto} from any to {to} {w}{tail}\n"
                    ));
                }
            }
        }
    }
    for proto in ["tcp", "udp"] {
        for w in users().chain(group()) {
            out.push_str(&format!("block return out quick proto {proto} all {w}\n"));
        }
    }
    out
}

/// pfctl's two lines on stderr, before anything else, on every read (same run).
const ALTQ: &str = "No ALTQ support in kernel\nALTQ related functions disabled\n";

/// What `sysadminctl -addUser` prints, exit 0 and no record made, when the
/// policy refuses the password (V by run, CI run 47678414012, step 1).
const ADD_5402: &str = "2026-12-06 17:19:39.343 sysadminctl[1189:6752] ----------------------------\n\
2026-12-06 17:19:39.344 sysadminctl[1189:6752] No clear text password or interactive option was specified (adduser, change/reset password will not allow user to use FDE) !\n\
2026-12-06 17:19:39.344 sysadminctl[1189:6752] ----------------------------\n\
2026-12-06 17:19:39.347 sysadminctl[1189:6752] New account password error.  (5402)\n";

/// What `dscl . -read /Users/<name> RealName UniqueID` prints for a user
/// whose RealName has a space: the value on the next line, indented by
/// one space (V by run, CI run 47678414012).
fn dscl_user(real: &str, uid: u32) -> String {
    format!("RealName:\n {real}\nUniqueID: {uid}\n")
}

/// What `dscl` prints for a record that is not there, exit 56 (V by run,
/// CI run 47678414012; the parser goes by the error's name).
const DSCL_NOT_FOUND: &str = "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n";

pub(crate) fn dir(uid: u32, mode: u32) -> Stat {
    Stat {
        uid,
        mode,
        dir: true,
        link: false,
    }
}
pub(crate) fn file(uid: u32, mode: u32) -> Stat {
    Stat {
        uid,
        mode,
        dir: false,
        link: false,
    }
}
pub(crate) fn link() -> Stat {
    Stat {
        uid: 0,
        mode: 0o755,
        dir: false,
        link: true,
    }
}

impl Stub {
    /// `/` and the root folders on the way to every path the tests use,
    /// root's 0755, as on the Mac (`/private/var/lib` root:wheel 0755,
    /// B0-2).
    pub(crate) fn mac() -> Self {
        let mut s = Stub::default();
        for d in [
            "/",
            "/private",
            "/private/var",
            "/private/var/lib",
            "/private/var/lib/derm",
            "/private/var/lib/derm/agents",
            "/private/var/db",
            "/private/var/db/derm",
            "/private/etc",
            "/private/etc/derm",
            "/private/etc/sudoers.d",
            "/usr",
            "/usr/local",
            "/usr/local/lib",
            "/usr/local/lib/derm",
            "/usr/local/lib/derm/bin",
            "/Library",
            "/Library/LaunchDaemons",
        ] {
            s.stat.insert(d.into(), dir(0, 0o755));
        }
        s
    }
    pub(crate) fn put(&mut self, p: &str, st: Stat) {
        self.stat.insert(p.into(), st);
    }
    pub(crate) fn reply(&mut self, argv: &str, code: i32, out: &str) {
        self.replies.insert(argv.into(), (code, out.into()));
    }
    /// pfctl's words (V by run, CI run 47683178483).
    fn pfctl(&mut self, argv: &[String]) -> String {
        let line = argv[1..].join(" ");
        let shown = match line.as_str() {
            "-s info" if self.pf_refs.is_empty() => {
                "Status: Disabled                              Debug: Urgent\n".into()
            }
            "-s info" => "Status: Enabled for 0 days 00:00:01           Debug: Urgent\n".into(),
            "-s References" if self.pf_refs.is_empty() => "No pf starter references held\n".into(),
            "-s References" => {
                let mut t =
                    "TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n"
                        .to_string();
                for r in &self.pf_refs {
                    t.push_str(&format!(
                        "1236     pfctl                        {r}      0 days 00:00:01\n"
                    ));
                }
                t
            }
            "-s rules" => {
                "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
                    .into()
            }
            "-s nat" => "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n".into(),
            "-a com.apple/derm-agents -s rules" => self.pf_rules.clone(),
            "-a com.apple/derm-agents -f /private/etc/derm/pf.anchor" => {
                let text = &self.files[PF_ANCHOR_FILE];
                let ids = |after: &str| -> Vec<u32> {
                    let l = text
                        .lines()
                        .find(|l| l.starts_with("block") && l.contains(after));
                    l.and_then(|l| l.split(after).nth(1))
                        .unwrap()
                        .split(|c: char| !c.is_ascii_digit())
                        .filter_map(|n| n.parse().ok())
                        .collect()
                };
                self.pf_rules = pf_rules_shown(&ids(" user "), ids(" group ")[0]);
                String::new()
            }
            _ => String::new(),
        };
        format!("{shown}{ALTQ}")
    }
    /// The LaunchDaemon's line: the shell opens the token file first, and
    /// what it prints is in it whether or not pf was turned on.
    fn pf_daemon(&mut self) {
        if !self.stat.get("/private/var/db/derm").is_some_and(|s| s.dir) {
            return;
        }
        let text = self.pf_daemon_prints.clone().unwrap_or_else(|| {
            self.pf_refs.push(PF_TOKEN.into());
            format!("{ALTQ}pf enabled\nToken : {PF_TOKEN}\n")
        });
        self.files.insert(PF_TOKEN_FILE.into(), text);
        self.stat.insert(PF_TOKEN_FILE.into(), file(0, 0o600));
    }
    fn answer(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        let joined = argv.join(" ");
        if argv[0] == "/bin/test" {
            let there = self.stat.contains_key(&argv[3]);
            return Ran {
                code: i32::from(there),
                out: String::new(),
            };
        }
        if argv[0] == "/bin/rm" {
            if let Some(e) = self.refused.get(&argv[2]) {
                return Ran {
                    code: 1,
                    out: format!("rm: {}: {e}\n", argv[2]),
                };
            }
            // A reply set for this `rm` is its failure: nothing goes.
            if let Some(r) = self.replies.get(&joined) {
                return Ran {
                    code: r.0,
                    out: r.1.clone(),
                };
            }
            let p = argv[2].clone();
            let under = format!("{p}/");
            self.stat.retain(|k, _| *k != p && !k.starts_with(&under));
            self.files.retain(|k, _| *k != p && !k.starts_with(&under));
            return Ran::default();
        }
        if let Some(r) = self.replies.get(&joined) {
            return Ran {
                code: r.0,
                out: r.1.clone(),
            };
        }
        if argv[0] == "/sbin/pfctl" {
            return Ran {
                code: 0,
                out: self.pfctl(argv),
            };
        }
        if argv[0] == "/bin/launchctl" && argv[1] == "bootstrap" {
            self.pf_daemon();
            return Ran::default();
        }
        if argv[0] == "/usr/bin/dscl" && argv.len() >= 4 && argv[2] == "-read" {
            if let Some(name) = argv[3].strip_prefix("/Users/") {
                return match self.users.get(name) {
                    Some((uid, real)) => {
                        let mut out = String::new();
                        if let Some((gid, home, shell)) = self.made.get(name) {
                            for (key, v) in [
                                ("NFSHomeDirectory", home),
                                ("PrimaryGroupID", gid),
                                ("UserShell", shell),
                            ] {
                                if argv.iter().any(|a| a == key) {
                                    out.push_str(&format!("{key}: {v}\n"));
                                }
                            }
                        }
                        out.push_str(&dscl_user(real, *uid));
                        Ran { code: 0, out }
                    }
                    None => Ran {
                        code: 56,
                        out: DSCL_NOT_FOUND.into(),
                    },
                };
            }
            if let Some(name) = argv[3].strip_prefix("/Groups/") {
                return if self.groups.contains(name) {
                    Ran {
                        code: 0,
                        out: "PrimaryGroupID: 601\n".into(),
                    }
                } else {
                    Ran {
                        code: 56,
                        out: DSCL_NOT_FOUND.into(),
                    }
                };
            }
        }
        if argv[0] == "/usr/sbin/sysadminctl" && argv[1] == "-deleteUser" {
            self.users.remove(&argv[2]);
            self.made.remove(&argv[2]);
            self.disabled.remove(&argv[2]);
            return Ran::default();
        }
        if argv[0] == "/usr/bin/pwpolicy" && argv[1] == "-u" {
            let u = argv[2].clone();
            if !self.users.contains_key(&u) {
                return Ran {
                    code: 1,
                    out: format!("Error: user <{u}> not found\n"),
                };
            }
            let out = if argv[3] == "-disableuser" {
                self.disabled.insert(u.clone());
                format!("Disabling account for user <{u}>\n")
            } else if self.disabled.contains(&u) {
                format!("User <{u}> is not allowed to authenticate: Credential verification failed because account is disabled.\n")
            } else {
                format!("Policy allows user <{u}> to authenticate\n")
            };
            return Ran { code: 0, out };
        }
        if argv[0] == "/usr/bin/dsmemberutil" {
            let not = if self.disabled.contains(&argv[3]) {
                ""
            } else {
                "not "
            };
            return Ran {
                code: 0,
                out: format!("user is {not}a member of the group\n"),
            };
        }
        if argv[0] == "/usr/sbin/sysadminctl" && argv[1] == "-addUser" {
            // It reads one line of stdin when stdin is not a terminal, and
            // the Mac's policy wants four characters (M1-1).
            let pw = stdin.and_then(|i| i.lines().next()).unwrap_or("");
            if pw.chars().count() < 4 {
                return Ran {
                    code: 0,
                    out: ADD_5402.into(),
                };
            }
            let arg = |k: &str| {
                let i = argv.iter().position(|a| a == k).unwrap();
                argv[i + 1].clone()
            };
            self.made
                .insert(argv[2].clone(), (arg("-GID"), arg("-home"), arg("-shell")));
            let real = argv
                .iter()
                .position(|a| a == "-fullName")
                .map(|i| argv[i + 1].clone())
                .unwrap_or_default();
            let uid = argv
                .iter()
                .position(|a| a == "-UID")
                .map(|i| argv[i + 1].parse().unwrap())
                .unwrap_or(0);
            self.users.insert(argv[2].clone(), (uid, real));
            return Ran::default();
        }
        if argv[0] == "/usr/sbin/dseditgroup" && argv[2] == "delete" {
            self.groups.remove(&argv[3]);
            return Ran::default();
        }
        if argv[0] == "/bin/mkdir" {
            let mode = u32::from_str_radix(&argv[2], 8).unwrap();
            self.stat.insert(argv[3].clone(), dir(0, mode));
            return Ran::default();
        }
        if argv[0] == "/bin/mv" {
            let (from, to) = (&argv[2], argv[3].clone());
            if let Some(f) = self.files.remove(from) {
                self.files.insert(to.clone(), f);
            }
            if let Some(st) = self.stat.remove(from) {
                self.stat.insert(to, st);
            }
            return Ran::default();
        }
        if argv[0] == "/usr/sbin/chown" {
            let uid: u32 = argv[2].split(':').next().unwrap().parse().unwrap();
            if let Some(s) = self.stat.get_mut(&argv[3]) {
                s.uid = uid;
            }
            return Ran::default();
        }
        if argv[0] == "/bin/chmod" && argv[1] == "-h" {
            if let Some(s) = self.stat.get_mut(&argv[3]) {
                s.mode = u32::from_str_radix(&argv[2], 8).unwrap();
            }
            return Ran::default();
        }
        let (code, out) = self
            .replies
            .get(&joined)
            .cloned()
            .unwrap_or((0, String::new()));
        Ran { code, out }
    }
}

impl Host for Stub {
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        self.calls.push(format!("root: {}", argv.join(" ")));
        self.acts.push(argv.join(" "));
        if let Some(i) = stdin {
            self.stdins.push(i.into());
        }
        self.answer(argv, stdin)
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.calls.push(format!("{uid}: {}", argv.join(" ")));
        if let Some(i) = stdin {
            self.stdins.push(i.into());
        }
        if argv[0] == "/bin/chmod" {
            if let Some(s) = self.stat.get_mut(&argv[2]) {
                s.mode = u32::from_str_radix(&argv[1], 8).unwrap();
            }
            return Ran::default();
        }
        self.answer(argv, stdin)
    }
    fn lstat(&self, path: &str) -> Option<Stat> {
        if self.denied.contains_key(path) {
            return None;
        }
        self.stat.get(path).copied()
    }
    fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
        if let Some(e) = self.denied.get(path) {
            return Err(format!("{path} could not be read: {e}"));
        }
        Ok(self.stat.get(path).copied())
    }
    fn read(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }
    fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        if let Some(e) = self.denied.get(path) {
            return Err(format!("{path}: {e}"));
        }
        if !self.stat.get(path).is_some_and(|s| s.dir) {
            return Ok(None);
        }
        let under = format!("{path}/");
        let mut names: Vec<String> = self
            .stat
            .keys()
            .chain(self.files.keys())
            .filter_map(|k| k.strip_prefix(&under))
            .filter(|n| !n.contains('/'))
            .map(str::to_string)
            .collect();
        names.sort();
        names.dedup();
        Ok(Some(names))
    }
    fn pause(&mut self, _d: std::time::Duration) {
        self.pauses += 1;
    }
    fn lock(&mut self, _path: &str) -> Result<Box<dyn std::any::Any>, String> {
        struct Held(std::rc::Rc<std::cell::Cell<u32>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        self.held.set(self.held.get() + 1);
        Ok(Box::new(Held(self.held.clone())))
    }
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
        self.acts.push(format!("write {path}"));
        if let Some(e) = self.refused.get(path) {
            return Err(format!("{path}: {e}"));
        }
        self.writes.push((path.into(), self.held.get() > 0));
        self.files.insert(path.into(), text.into());
        self.stat.insert(path.into(), file(0, mode));
        Ok(())
    }
    /// As the real host: the file it finds keeps its owner and mode.
    fn rewrite(&mut self, path: &str, text: &str) -> Result<(), String> {
        let was = self.stat.get(path).copied();
        self.write(path, text, 0o644)?;
        *self.acts.last_mut().unwrap() = format!("rewrite {path}");
        if let Some(st) = was {
            self.stat.insert(path.into(), st);
        }
        Ok(())
    }
}

const HOME: &str = "/private/var/lib/derm/agents/max";
const ROOTS: [&str; 4] = [
    "/usr/local/lib/derm",
    "/private/etc/derm",
    "/private/var/lib/derm",
    "/private/var/db/derm",
];

fn spec<'a>(accounts: &'a [(&'a str, u32, &'a str)]) -> UninstallSpec<'a> {
    UninstallSpec {
        accounts,
        group: "derm-agents",
        person_home: "/Users/tony",
        home_acl: Some("group:derm-agents deny list,search,readattr,readextattr,readsecurity"),
        sudoers_file: "/private/etc/sudoers.d/derm-tony",
        pf_anchor: PF_ANCHOR,
        launch_daemon: PF_DAEMON_LABEL,
        launch_daemon_plist: PF_DAEMON_PLIST,
        pf_token: Some("8313395401379684833"),
        pf_token_file: PF_TOKEN_FILE,
        root_dirs: &ROOTS,
    }
}

/// A full install, as the uninstaller finds it.
fn installed() -> Stub {
    let mut s = Stub::mac();
    s.put(HOME, dir(601, 0o700));
    s.put(&format!("{HOME}/signin"), dir(601, 0o700));
    s.put(PF_DAEMON_PLIST, file(0, 0o644));
    s.put(PF_TOKEN_FILE, file(0, 0o600));
    s.put("/private/etc/sudoers.d/derm-tony", file(0, 0o440));
    s.files
        .insert(CRON_DENY.into(), "# the person's\nbob\nderm-max\n".into());
    s.files.insert(AT_DENY.into(), "derm-max\n".into());
    // The account with derm's mark, and the group (part 3).
    s.users
        .insert("derm-max".into(), (601, account_mark("max")));
    s.groups.insert("derm-agents".into());
    s
}

#[test]
fn a_full_uninstall_removes_everything_and_takes_the_deny_lines_out() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    for p in [
        HOME,
        PF_DAEMON_PLIST,
        PF_TOKEN_FILE,
        "/private/etc/sudoers.d/derm-tony",
    ]
    .into_iter()
    .chain(ROOTS)
    {
        assert!(h.lstat(p).is_none(), "{p} left");
    }
    assert_eq!(h.files[CRON_DENY], "# the person's\nbob\n");
    assert_eq!(h.files[AT_DENY], "");
    assert!(h
        .calls
        .contains(&"root: /usr/sbin/sysadminctl -deleteUser derm-max -secure".to_string()));
}

#[test]
fn a_bootout_of_nothing_loaded_reads_as_already_gone() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.reply(
        "/bin/launchctl bootout user/601",
        3,
        "Boot-out failed: 3: No such process\n",
    );
    h.reply(
        &format!("/bin/launchctl bootout system/{PF_DAEMON_LABEL}"),
        3,
        "Boot-out failed: 3: No such process\n",
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(done
        .notes
        .iter()
        .any(|n| n.starts_with("user/601: not loaded, already gone")));
    assert!(done
        .notes
        .iter()
        .any(|n| n.contains(&format!("system/{PF_DAEMON_LABEL}: not loaded"))));
}

#[test]
fn any_other_failed_step_fails_the_uninstall_and_the_rest_still_runs() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    // M1-1 changed the step that fails here from `-deleteUser` to the ACL's:
    // an account that is still there now keeps the walls and the undo
    // (`m11_a_delete_that_exits_0_and_leaves_the_record_keeps_the_undo`).
    let acl = format!(
        "/bin/chmod -a {} /Users/tony",
        "group:derm-agents deny list,search,readattr,readextattr,readsecurity"
    );
    h.reply(&acl, 1, "No ACL present\n");
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures.len(), 1, "{done:?}");
    assert!(done.failures[0].contains(&acl));
    // The steps after it ran.
    assert!(h.lstat(PF_TOKEN_FILE).is_none());
    assert_eq!(h.files[AT_DENY], "");
    // M1-1's review, R3: the registry and the undo itself stay, so the
    // undo it asks for can run; that run finishes.
    for d in ROOTS {
        assert!(h.lstat(d).is_some(), "{d} removed after a failed step");
    }
    h.replies.remove(&acl);
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    for d in ROOTS {
        assert!(h.lstat(d).is_none(), "{d} left");
    }
}

#[test]
fn a_home_that_is_a_link_is_never_removed() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put(HOME, link());
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(
        done.failures.iter().any(|f| f.contains("is a link")),
        "{done:?}"
    );
    assert!(!h
        .calls
        .iter()
        .any(|c| c == &format!("root: /bin/rm -rf {HOME}")));
    // And the check after it names it.
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{HOME} is still there")));
}

#[test]
fn a_removal_under_a_folder_that_is_a_link_or_not_roots_is_refused() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put("/private/var/lib/derm/agents", link());
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed")) && f.contains("is a link")));
    assert!(!h
        .calls
        .iter()
        .any(|c| c == &format!("root: /bin/rm -rf {HOME}")));

    let mut h = installed();
    h.put("/private/var/lib/derm/agents", dir(601, 0o755));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed"))));

    let mut h = installed();
    h.put("/private/var/lib/derm/agents", dir(0, 0o777));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed"))));
}

#[test]
fn a_file_where_a_folder_was_named_or_the_reverse_is_not_removed() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put(HOME, file(601, 0o600));
    h.put(PF_TOKEN_FILE, dir(0, 0o700));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{HOME} is not a folder: not removed")));
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{PF_TOKEN_FILE} is a folder: not removed")));
}

#[test]
fn a_second_run_after_a_full_uninstall_changes_nothing_and_passes() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    run_uninstall(&mut h, &spec(&accts));
    h.reply("/bin/launchctl bootout user/601", 3, "No such process");
    let before = h.calls.len();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(!h.calls[before..].iter().any(|c| c.contains("/bin/rm ")));
    assert!(done
        .notes
        .iter()
        .any(|n| n == &format!("{HOME}: already gone")));
}

#[test]
fn a_spec_the_uninstaller_refuses_removes_nothing() {
    let accts = [("max", 601, HOME)];
    let mut h = installed();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done.failures[0].starts_with("nothing removed"));
    assert!(h.calls.is_empty());
    assert_eq!(h.files[AT_DENY], "derm-max\n");
}

#[test]
fn the_deny_lines_are_written_once_keeping_the_persons_lines() {
    let mut h = Stub::mac();
    h.files.insert(CRON_DENY.into(), "bob".into());
    write_deny_lines(&mut h, &["derm-max", "derm-pro"]).unwrap();
    write_deny_lines(&mut h, &["derm-max"]).unwrap();
    assert_eq!(h.files[CRON_DENY], "bob\nderm-max\nderm-pro\n");
    // A deny file that is a link is refused.
    let mut h = Stub::mac();
    h.put(AT_DENY, link());
    assert!(write_deny_lines(&mut h, &["derm-max"]).is_err());
    assert!(write_deny_lines(&mut Stub::mac(), &["bob"]).is_err());
}

const KC: &str = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";

fn keychain_host() -> Stub {
    let mut h = Stub::mac();
    // What `create-keychain` leaves (B0 R4c: the file 0644, the account's).
    h.put(KC, file(601, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{KC}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {KC}"),
        36,
        "security: SecKeychainCopySettings ...: User interaction is not allowed.\n",
    );
    h
}

#[test]
fn the_keychain_is_made_as_the_account_with_the_password_on_stdin_only() {
    let mut h = keychain_host();
    make_keychain(&mut h, 601, KC).unwrap();
    // Every command as the account, none as root.
    assert!(
        h.calls.iter().all(|c| c.starts_with("601: ")),
        "{:?}",
        h.calls
    );
    assert_eq!(h.calls[0], "601: /usr/bin/security -i");
    assert_eq!(h.calls[1], format!("601: /bin/chmod 0600 {KC}"));
    // The password went in on stdin, in the recipe, and on no argv.
    let stdin = &h.stdins[0];
    let pw = stdin.lines().next().unwrap().split(' ').nth(2).unwrap();
    assert_eq!(pw.len(), 64);
    assert!(!h.calls.iter().any(|c| c.contains(pw)));
    assert_eq!(stdin.lines().count(), 4);
    assert_eq!(h.lstat(KC).unwrap().mode, 0o600);
}

#[test]
fn a_keychain_session_that_went_wrong_is_caught_after_it() {
    // `security -i` goes on after a failed line, so only the check tells.
    // Another default keychain (create-keychain failed, the file was there).
    let mut h = keychain_host();
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        "    \"/private/var/lib/derm/agents/max/Library/Keychains/login.keychain-db\"\n",
    );
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("default keychain"));
    // Not locked (`show-keychain-info` answers 0).
    let mut h = keychain_host();
    h.reply(&format!("/usr/bin/security show-keychain-info {KC}"), 0, "");
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("not 36"));
    // The file is not there under that name.
    let mut h = keychain_host();
    h.stat.remove(KC);
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("not there"));
    // The file is someone else's, or a link.
    let mut h = keychain_host();
    h.put(KC, file(0, 0o644));
    assert!(make_keychain(&mut h, 601, KC).is_err());
    let mut h = keychain_host();
    h.put(KC, link());
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("a link"));
    // A bad path is refused before anything runs.
    let mut h = keychain_host();
    assert!(make_keychain(&mut h, 601, "/tmp/a b").is_err());
    assert!(h.calls.is_empty());
}

#[test]
fn the_keychain_lives_in_the_accounts_own_library() {
    assert_eq!(keychain_path(HOME), KC);
}

#[test]
fn the_account_folders_are_made_0700_and_the_accounts() {
    let spec = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["claude-code", "codex", "pi"],
    };
    let mut h = Stub::mac();
    make_account_folders(&mut h, &spec).unwrap();
    for f in [
        HOME,
        &format!("{HOME}/signin"),
        &format!("{HOME}/Library/Keychains"),
        &format!("{HOME}/signin/claude-code"),
        &format!("{HOME}/signin/pi"),
    ] {
        assert_eq!(h.lstat(f), Some(dir(601, 0o700)), "{f}");
    }
    // Made by mkdir 0700, never createhomedir's 0750 (contract C3).
    assert!(h
        .calls
        .contains(&format!("root: /bin/mkdir -m 0700 {HOME}")));
    assert!(!h.calls.iter().any(|c| c.contains("createhomedir")));
}

/// `security default-keychain -d user -s` writes the user domain's default
/// to `$HOME/Library/Preferences/com.apple.security.plist` by a plain
/// `open(O_CREAT)` that makes no folder and ignores its error
/// (Security-61901.120.67 `OSX/libsecurity_keychain/lib/DLDBListCFPref.cpp:67,
/// 164, 316-336`), so without this folder the recipe's default is lost and
/// the read back finds none (root-macos at `cb57c45`). The installer makes
/// it, the account's at 0700, before the keychain session.
#[test]
fn the_account_folders_include_library_preferences_where_security_keeps_the_default() {
    let spec = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["codex"],
    };
    let folders = account_folders(&spec).unwrap();
    let prefs = format!("{HOME}/Library/Preferences");
    let at = |f: &str| folders.iter().position(|x| x == f);
    assert!(
        at(&prefs).is_some_and(|p| at(&format!("{HOME}/Library")).is_some_and(|l| l < p)),
        "{folders:?}"
    );
    let mut h = Stub::mac();
    make_account_folders(&mut h, &spec).unwrap();
    assert_eq!(h.lstat(&prefs), Some(dir(601, 0o700)));
}

#[test]
fn an_account_folder_that_is_a_link_or_a_file_refuses_the_install() {
    let spec = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["codex"],
    };
    let mut h = Stub::mac();
    h.put(&format!("{HOME}/signin"), link());
    let e = make_account_folders(&mut h, &spec).unwrap_err();
    assert!(e.contains("not a folder"), "{e}");
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains(&format!("{HOME}/signin "))));
    // A parent that is a link.
    let mut h = Stub::mac();
    h.put("/private/var/lib/derm/agents", link());
    assert!(make_account_folders(&mut h, &spec).is_err());
    assert!(h.calls.is_empty());
    // A name or harness that is not plain.
    let bad = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["../x"],
    };
    assert!(account_folders(&bad).is_err());
}

#[test]
fn the_ssh_deny_is_written_only_when_sshd_reads_the_dropin_folder() {
    // macOS 26.5.1's sshd_config's line (V by run on Tony's Mac, B0-15).
    let mac = "# comment\nInclude /etc/ssh/sshd_config.d/*\n";
    assert_eq!(
        sshd_dropin(mac).unwrap().lines().last().unwrap(),
        "DenyGroups derm-agents"
    );
    assert!(sshd_dropin("#Include /etc/ssh/sshd_config.d/*\n").is_err());
    assert!(sshd_dropin("").unwrap_err().contains("by hand"));
}

#[test]
fn a_root_copy_must_be_roots_on_a_path_only_root_can_change() {
    let mut h = Stub::mac();
    let p = "/usr/local/lib/derm/bin/derm";
    h.put(p, file(0, 0o755));
    root_copy_ok(&h, p).unwrap();
    h.put("/usr/local/lib", dir(501, 0o755));
    assert!(root_copy_ok(&h, p).is_err());
    let mut h = Stub::mac();
    h.put(p, file(0, 0o775));
    assert!(root_copy_ok(&h, p).is_err());
    assert!(root_copy_ok(&h, "/opt/homebrew/bin/derm").is_err());
}

/// The scripts in `packaging/macos/agent-user/`, run with `--dry-run`
/// (which changes nothing and runs on any system) by `/bin/sh`.
fn script(name: &str, args: &[&str]) -> (i32, String, String) {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/agent-user");
    let out = std::process::Command::new("/bin/sh")
        .arg(dir.join(name))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_installer_dry_run_names_each_root_copy_and_hands_the_account_to_it() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Max",
            "--derm",
            derm,
        ],
    );
    assert_eq!(code, 0, "{err}");
    let cmds: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("   $ "))
        .collect();
    // Fix 4 (review 3 L1): root's copy of --derm (in a folder of root's,
    // made by a redirect) is what the root copy is installed from, never
    // --derm itself (`f4_the_installer_installs_no_root_copy_...`).
    let src = format!("/usr/local/lib/derm/.install.{}", {
        let mk = cmds[1].strip_prefix("/bin/mkdir -m 0700 ").unwrap();
        mk.strip_prefix("/usr/local/lib/derm/.install.").unwrap()
    });
    assert_eq!(
        cmds[..3],
        [
            "/usr/bin/install -d -o root -g wheel -m 0755 /usr/local/lib/derm /usr/local/lib/derm/bin /private/etc/derm",
            &*format!("/bin/mkdir -m 0700 {src}"),
            &*format!("/usr/bin/install -o root -g wheel -m 0755 {src}/derm /usr/local/lib/derm/bin/derm"),
        ]
    );
    assert!(out.contains(&format!("{derm} to {src}/derm")), "{out}");
    assert!(cmds
        .iter()
        .any(|c| c.ends_with(" /usr/local/lib/derm/agent-user/uninstall.sh")));
    assert!(cmds.contains(&"/usr/bin/systemextensionsctl list"));
    // The account steps run from the root copy, never from --derm.
    assert_eq!(
        cmds.last().unwrap(),
        &"/usr/local/lib/derm/bin/derm agents macos-install --account max --subscription Max"
    );
    // Every program by absolute path (rules case 37).
    assert!(cmds.iter().all(|c| c.starts_with('/')), "{cmds:?}");
}

/// B3-R4: `--subscription <label>` is required (as Linux's
/// `install-account.sh`) and handed to the root copy, which writes it to
/// C1's `subscription`.
#[test]
fn p3a_the_installer_takes_the_subscription_and_hands_it_to_the_root_copy() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Tony's Max",
            "--derm",
            derm,
        ],
    );
    assert_eq!(code, 0, "{err}");
    let last = out
        .lines()
        .filter_map(|l| l.strip_prefix("   $ "))
        .next_back()
        .unwrap()
        .to_string();
    assert_eq!(
        last,
        "/usr/local/lib/derm/bin/derm agents macos-install --account max --subscription Tony's Max"
    );
    for bad in [&["--subscription", ""][..], &[][..]] {
        let mut a = vec!["--dry-run", "--account", "max", "--derm", derm];
        a.extend_from_slice(bad);
        let (code, out, err) = script("install.sh", &a);
        assert_eq!(code, 1, "{bad:?}: {out}");
        assert!(err.contains("--subscription"), "{err}");
        assert!(!out.contains("== 1."), "{bad:?}: {out}");
    }
}

/// The installer as a real run (no `--dry-run`), with only `PATH` and,
/// when given, `SUDO_USER` in its environment.
#[cfg(unix)]
fn real_install(path: &str, sudo_user: Option<&str>) -> (Option<i32>, String, String) {
    let derm = std::env::current_exe().unwrap();
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/agent-user");
    let mut c = std::process::Command::new("/bin/sh");
    c.arg(dir.join("install.sh"))
        .args(["--account", "max", "--subscription", "CI", "--derm"])
        .arg(&derm)
        .arg("--yes")
        .env_clear()
        .env("PATH", path)
        .stdin(std::process::Stdio::null());
    if let Some(u) = sudo_user {
        c.env("SUDO_USER", u);
    }
    let out = c.output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// This test process's own login name, by `/usr/bin/id -un`.
#[cfg(unix)]
fn login_name() -> String {
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// G2a line 6: step 4b makes the person's own daemon bridges folder, so a
/// real run must come through sudo from a person who is a real user and
/// not root. With no `SUDO_USER`, `SUDO_USER=root`, an empty one, or one
/// that names no user (item 4 review N1), it refuses before any change:
/// before the build is asked (`/private/var/root/.derm-ask.*`) and before
/// step 1. The check comes first, so it runs on any system. CI's
/// root-macos-chat.sh runs the same cases as root on macOS.
///
/// Changed for review L4, recorded: the test no longer plants `uname` and
/// `id` on `PATH` to reach the check (the installer now calls them by full
/// path, which no stub can stand in for); the check moved before them.
#[cfg(unix)]
#[test]
fn g2a_6_a_real_install_refuses_without_a_person_through_sudo() {
    for sudo_user in [None, Some("root"), Some(""), Some("derm-no-such-user-n1")] {
        let (code, stdout, err) = real_install("/usr/bin:/bin", sudo_user);
        assert_eq!(code, Some(1), "{sudo_user:?}: {stdout} {err}");
        assert!(
            err.contains("run through sudo as the person"),
            "{sudo_user:?}: {err}"
        );
        assert!(!stdout.contains("== "), "{sudo_user:?}: {stdout}");
        assert!(!err.contains("could not be asked"), "{sudo_user:?}: {err}");
    }
    // A real person passes this check and stops at the next one (not
    // macOS, or not root): the check refuses only what it names.
    let me = login_name();
    if me != "root" {
        let (code, stdout, err) = real_install("/usr/bin:/bin", Some(&me));
        assert_eq!(code, Some(1), "{stdout} {err}");
        assert!(!err.contains("run through sudo as the person"), "{err}");
        assert!(
            err.contains("this installer is for macOS") || err.contains("run as root"),
            "{err}"
        );
    }
}

/// Item 4 review L4: under macOS's sudo the person's `PATH` is kept (rules
/// case 380), so the installer, run as root, runs nothing from it: it sets
/// its own `PATH` first (review R2-L2) and calls `uname` and `id` by full
/// path. None of `uname`, `id`, `dirname`, `stat`, `grep` and `sed`
/// planted first on `PATH` runs, and the run ends at the system check
/// (review R2-L3), not before it.
#[cfg(unix)]
#[test]
fn l4_the_installer_runs_no_uname_or_id_from_path() {
    let me = login_name();
    if me == "root" {
        return; // as root on macOS the run would go on to make changes
    }
    let stubs = std::env::temp_dir().join(format!("derm-l4-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&stubs);
    std::fs::create_dir_all(&stubs).unwrap();
    let ran = stubs.join("ran");
    for (name, out) in [
        ("uname", "Darwin"),
        ("id", "0"),
        ("dirname", "."),
        ("stat", "0 755"),
        ("grep", ""),
        ("sed", ""),
    ] {
        let f = stubs.join(name);
        let body = format!("#!/bin/sh\necho {name} >>'{}'\necho {out}\n", ran.display());
        // A stand-in that cannot be started would pass for one that was not run.
        crate::test_exec::write_exec(&f, body.as_bytes(), 0o755);
    }
    let (code, stdout, err) =
        real_install(&format!("{}:/usr/bin:/bin", stubs.display()), Some(&me));
    let planted = std::fs::read_to_string(&ran).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&stubs);
    assert_eq!(planted, "", "a planted program ran: {planted}");
    assert_eq!(code, Some(1), "{stdout} {err}");
    assert!(!stdout.contains("== "), "{stdout}");
    assert!(
        err.contains("this installer is for macOS") || err.contains("run as root"),
        "the run ended at the system check: {err}"
    );
}

#[test]
fn the_installer_refuses_a_slug_that_is_not_plain_or_is_reserved() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    for bad in [
        "",
        "Max",
        "a;b",
        "a b",
        "agent",
        "agents",
        "agent-x",
        "abcdefghijklmnop",
        "../x",
    ] {
        let (code, out, _) = script(
            "install.sh",
            &[
                "--dry-run",
                "--account",
                bad,
                "--subscription",
                "Max",
                "--derm",
                derm,
            ],
        );
        assert_eq!(code, 1, "{bad:?}");
        assert!(!out.contains("== 1."), "{bad:?}: {out}");
    }
    // A relative --derm, and a real run off macOS, change nothing.
    let (code, ..) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Max",
            "--derm",
            "derm",
        ],
    );
    assert_eq!(code, 1);
    // Changed set-up, recorded (item 4 review N1): the person check now
    // comes first, so this run names a real user who is not root
    // (`nobody`) to reach the system check it is about.
    #[cfg(unix)]
    if !cfg!(target_os = "macos") {
        let (code, out, err) = real_install("/usr/bin:/bin", Some("nobody"));
        assert_eq!(code, Some(1));
        assert!(err.contains("for macOS") && !out.contains("== 1."), "{err}");
    }
}

#[test]
fn the_uninstaller_dry_run_checks_itself_first_and_hands_the_rest_to_the_root_copy() {
    let (code, out, err) = script("uninstall.sh", &["--dry-run", "--account", "max"]);
    assert_eq!(code, 0, "{err}");
    let steps: Vec<&str> = out.lines().filter(|l| l.starts_with("== ")).collect();
    assert!(steps[0].starts_with("== 0. this copy and derm's root copy"));
    assert!(out.contains("$ /usr/local/lib/derm/bin/derm agents macos-uninstall --account max"));
    let (code, ..) = script("uninstall.sh", &["--dry-run", "--account", "a;b"]);
    assert_eq!(code, 1);
}

#[test]
fn neither_script_removes_a_folder_itself() {
    // Folder removals are the runner's, which reads each with lstat first.
    for name in ["install.sh", "uninstall.sh"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/macos/agent-user");
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            assert!(!line.contains("rm -r"), "{name}: {line}");
        }
    }
}

#[test]
fn a_free_id_is_the_lowest_unused_from_601() {
    assert_eq!(free_id("root 0\ntony 501\n").unwrap(), 601);
    assert_eq!(free_id("a 601\nb   602\nc 604\n_x -2\n").unwrap(), 603);
    assert!(free_id("garbled line\n").is_err());
}

#[test]
fn the_sudoers_rule_names_only_the_helper_and_never_setenv() {
    let (path, text) = sudoers_rule("tony").unwrap();
    assert_eq!(path, "/private/etc/sudoers.d/derm-tony");
    let rule = text.lines().last().unwrap();
    assert_eq!(
        rule,
        "tony ALL=(root) NOPASSWD: /usr/local/lib/derm/bin/derm-macos-account"
    );
    assert!(!text.contains("SETENV"));
    for bad in ["root", "", "Tony", "a b", "x\nALL ALL=(ALL) ALL", "../x"] {
        assert!(sudoers_rule(bad).is_err(), "{bad:?}");
    }
}

fn install_spec<'a>(acl: Option<&'a str>) -> InstallSpec<'a> {
    InstallSpec {
        account: AccountSpec {
            name: "derm-max",
            uid: 601,
            gid: 601,
            harnesses: &["claude-code", "codex", "pi"],
        },
        all_uids: &[601],
        group_exists: false,
        person: "tony",
        person_home_acl: acl,
    }
}

pub(crate) fn install_host() -> Stub {
    let mut h = keychain_host();
    h.stat.remove(KC);
    // `security -i` makes the keychain file (B0 R4c: 0644, the account's).
    h.put(KC, file(601, 0o644));
    h.put("/Users", dir(0, 0o755));
    h.put("/Users/tony", dir(501, 0o750));
    h
}

#[test]
fn the_install_walls_the_uid_before_the_account_exists_and_adds_sudoers_last() {
    let mut h = install_host();
    run_install(&mut h, &install_spec(Some("/Users/tony"))).unwrap();
    let pos = |needle: &str| {
        h.calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not run: {:?}", h.calls))
    };
    assert!(pos("/sbin/pfctl -a com.apple/derm-agents -f") < pos("sysadminctl -addUser"));
    assert!(pos("launchctl bootstrap system") < pos("sysadminctl -addUser"));
    assert!(pos("dseditgroup -o create -i 601 derm-agents") < pos("sysadminctl -addUser"));
    assert!(pos("sysadminctl -addUser") < pos("pwpolicy -u derm-max -disableuser"));
    assert!(pos("pwpolicy") < pos("/usr/bin/security -i"));
    assert!(pos("/bin/chmod +a group:derm-agents deny") < pos("visudo"));
    let last = h.calls.last().unwrap();
    assert_eq!(
        last,
        "root: /bin/mv -f /private/etc/sudoers.d/derm-tony.derm-new /private/etc/sudoers.d/derm-tony"
    );
    assert!(h.calls[h.calls.len() - 2]
        .ends_with("visudo -cf /private/etc/sudoers.d/derm-tony.derm-new"));
    assert!(h
        .calls
        .iter()
        .any(|c| c.contains("-home /private/var/lib/derm/agents/max -password -")));
    assert!(h.files[PF_ANCHOR_FILE].contains("user { 601 }"));
    assert!(h.files[PF_DAEMON_PLIST].contains(PF_DAEMON_LABEL));
    assert_eq!(
        h.files[HOME_ACL_RECORD],
        format!("/Users/tony\n{}\n", home_acl_entry())
    );
    assert_eq!(h.files[CRON_DENY], "derm-max\n");
    assert_eq!(h.lstat(HOME), Some(dir(601, 0o700)));
}

#[test]
fn a_failed_install_step_stops_before_the_account_can_be_started() {
    let mut h = install_host();
    h.reply(
        "/usr/sbin/visudo -cf /private/etc/sudoers.d/derm-tony.derm-new",
        1,
        "syntax error",
    );
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    assert!(e.contains("visudo"), "{e}");
    assert!(!h.calls.iter().any(|c| c.contains("/bin/mv")));
    // pf refuses the anchor: nothing after it runs, no account is made.
    let mut h = install_host();
    h.reply(
        "/sbin/pfctl -a com.apple/derm-agents -f /private/etc/derm/pf.anchor",
        1,
        "syntax error",
    );
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
    // A keychain that did not come out locked stops it before sudoers.
    let mut h = install_host();
    h.reply(&format!("/usr/bin/security show-keychain-info {KC}"), 0, "");
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("visudo")));
}

#[test]
fn a_second_account_reuses_the_group_and_the_running_daemon() {
    let mut h = install_host();
    h.pf_daemon();
    let mut spec = install_spec(None);
    spec.group_exists = true;
    spec.all_uids = &[601, 602];
    run_install(&mut h, &spec).unwrap();
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains("dseditgroup") || c.contains("bootstrap")));
    assert!(h.files[PF_ANCHOR_FILE].contains("user { 601, 602 }"));
    // The anchor must name the account being made.
    spec.all_uids = &[602];
    assert!(run_install(&mut install_host(), &spec).is_err());
}

#[test]
fn the_install_never_writes_through_a_link() {
    let mut h = install_host();
    h.put(PF_ANCHOR_FILE, link());
    assert!(run_install(&mut h, &install_spec(None))
        .unwrap_err()
        .contains("link"));
    assert!(h.calls.is_empty());
}

// ---- Part 3: written before the code (red first), each failing on the
// part 2 head for the reason in its comment.

const ADA: &str = "/private/var/lib/derm/agents/ada";

/// Two accounts installed: max (601) and ada (602).
fn installed_two() -> Stub {
    let mut s = installed();
    s.put(ADA, dir(602, 0o700));
    s.users
        .insert("derm-ada".into(), (602, account_mark("ada")));
    s.files.insert(
        CRON_DENY.into(),
        "# the person's\nbob\nderm-max\nderm-ada\n".into(),
    );
    s.files
        .insert(AT_DENY.into(), "derm-max\nderm-ada\n".into());
    s.files.insert(
        PF_ANCHOR_FILE.into(),
        crate::agents::macos::install::pf_anchor(&[601, 602], 601).unwrap(),
    );
    s.put(PF_ANCHOR_FILE, file(0, 0o644));
    s
}

#[test]
fn an_account_without_derms_mark_is_never_deleted() {
    // Part 2 deleted any `derm-<slug>` name (Look out 6).
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.users.insert("derm-max".into(), (601, "Max Smith".into()));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(
        done.failures
            .first()
            .is_some_and(|f| f.starts_with("nothing removed") && f.contains("derm-max")),
        "{done:?}"
    );
    assert!(
        !h.calls
            .iter()
            .any(|c| c.contains("-deleteUser") || c.contains("/bin/rm") || c.contains("bootout")),
        "{:?}",
        h.calls
    );
    assert!(h.users.contains_key("derm-max"));
    // A mark with another uid is not derm's account either.
    let mut h = installed();
    h.users
        .insert("derm-max".into(), (777, account_mark("max")));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done.failures[0].starts_with("nothing removed"), "{done:?}");
    // A read derm cannot understand removes nothing (fail safe).
    let mut h = installed();
    h.reply(
        "/usr/bin/dscl . -read /Users/derm-max RealName UniqueID",
        1,
        "eDSPermissionError\n",
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done.failures[0].starts_with("nothing removed"), "{done:?}");
    assert!(!h.calls.iter().any(|c| c.contains("-deleteUser")));
}

#[test]
fn an_account_or_group_already_gone_is_read_first_and_not_deleted_again() {
    // Part 2 ran `sysadminctl -deleteUser` and `dseditgroup -o delete`
    // blind, and their failure for "not there" failed the run (Look out 4).
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.users.clear();
    h.groups.clear();
    // What a delete of nothing would answer (I): a failure.
    h.reply(
        "/usr/sbin/sysadminctl -deleteUser derm-max -secure",
        1,
        "user not found\n",
    );
    h.reply(
        "/usr/sbin/dseditgroup -o delete derm-agents",
        1,
        "not found\n",
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(!h.calls.iter().any(|c| c.contains("-deleteUser")));
    assert!(!h.calls.iter().any(|c| c.contains("dseditgroup")));
    assert!(done.notes.iter().any(|n| n == "derm-max: already gone"));
    assert!(done.notes.iter().any(|n| n == "derm-agents: already gone"));
    // The reads come before the deletes on a real run.
    let mut h = installed();
    run_uninstall(&mut h, &spec(&accts));
    let pos = |needle: &str| h.calls.iter().position(|c| c.contains(needle)).unwrap();
    assert!(pos("dscl . -read /Users/derm-max") < pos("-deleteUser derm-max"));
    assert!(pos("dscl . -read /Groups/derm-agents") < pos("dseditgroup -o delete"));
}

fn spec_two<'a>(accounts: &'a [(&'a str, u32, &'a str)]) -> UninstallSpec<'a> {
    spec(accounts)
}

#[test]
fn removing_one_of_two_accounts_keeps_the_shared_parts_and_drops_its_uid_from_the_anchor() {
    // Part 2 had only the full removal (Look out 5).
    let accts = [("derm-max", 601, HOME), ("derm-ada", 602, ADA)];
    let mut h = installed_two();
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601);
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(h.lstat(HOME).is_none());
    assert!(!h.users.contains_key("derm-max"));
    // ada and every shared part stay.
    assert!(h.lstat(ADA).is_some() && h.users.contains_key("derm-ada"));
    for p in [
        PF_DAEMON_PLIST,
        PF_TOKEN_FILE,
        "/private/etc/sudoers.d/derm-tony",
    ]
    .into_iter()
    .chain(ROOTS)
    {
        assert!(h.lstat(p).is_some(), "{p} removed with one account of two");
    }
    for c in &h.calls {
        assert!(
            !c.contains("dseditgroup")
                && !c.contains("bootout system/")
                && !c.contains("pfctl -X")
                && !c.contains(" -F all")
                && !c.contains("chmod -a"),
            "{c}"
        );
    }
    // The anchor names only ada now, and is loaded again after the delete.
    let anchor = &h.files[PF_ANCHOR_FILE];
    assert!(
        anchor.contains("user { 602 }") && !anchor.contains("601 "),
        "{anchor}"
    );
    let pos = |needle: &str| h.calls.iter().position(|c| c.contains(needle)).unwrap();
    assert!(pos("-deleteUser derm-max") < pos("pfctl -a com.apple/derm-agents -f"));
    assert!(pos("bootout user/601") < pos("-deleteUser derm-max"));
    assert_eq!(h.files[CRON_DENY], "# the person's\nbob\nderm-ada\n");
    assert_eq!(h.files[AT_DENY], "derm-ada\n");
    // The other account's mark is not needed to remove this one, but this
    // one's is.
    let mut h = installed_two();
    h.users.insert("derm-max".into(), (601, "Max Smith".into()));
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601);
    assert!(done.failures[0].starts_with("nothing removed"), "{done:?}");
    assert!(h.lstat(HOME).is_some());
    // A name that is not one of the accounts removes nothing.
    let mut h = installed_two();
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-bob", 601);
    assert!(done.failures[0].starts_with("nothing removed"), "{done:?}");
    assert!(h.calls.is_empty());
}

/// G2a item 5 (review R2-L1): each account's undo removes its own crontab
/// (`rm` of `tabs/<name>`) and its own `at` jobs before its deny line goes,
/// and leaves another account's. One that cannot be removed is named and
/// the deny line stays, so the wall holds.
#[test]
fn e5b_each_accounts_undo_removes_its_own_crontab_and_jobs() {
    let accts = [("derm-max", 601, HOME), ("derm-ada", 602, ADA)];
    let jobs = "/usr/lib/cron/jobs";
    let plant = |h: &mut Stub| {
        h.put("/usr/lib/cron/tabs/derm-max", file(0, 0o600));
        h.put("/usr/lib/cron/tabs/derm-ada", file(0, 0o600));
        h.put(jobs, dir(1, 0o755));
        h.put(&format!("{jobs}/a00001"), file(601, 0o700));
        h.put(&format!("{jobs}/a00002"), file(602, 0o700));
        h.put(&format!("{jobs}/.SEQ"), file(0, 0o644));
    };
    let mut h = installed_two();
    plant(&mut h);
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601);
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(h.lstat("/usr/lib/cron/tabs/derm-max").is_none());
    assert!(h.lstat(&format!("{jobs}/a00001")).is_none());
    assert!(
        h.lstat("/usr/lib/cron/tabs/derm-ada").is_some(),
        "ada's stays"
    );
    assert!(h.lstat(&format!("{jobs}/a00002")).is_some(), "ada's stays");
    assert!(
        h.lstat(&format!("{jobs}/.SEQ")).is_some(),
        "at's own file stays"
    );
    assert!(
        h.calls
            .iter()
            .any(|c| c == "root: /bin/rm -f /usr/lib/cron/tabs/derm-max"),
        "{:?}",
        h.calls
    );
    assert!(!h.files[CRON_DENY].contains("derm-max"));
    assert!(!h.files[AT_DENY].contains("derm-max"), "review N2");

    // A crontab that is a folder is not removed: named, and the deny line
    // stays.
    let mut h = installed_two();
    plant(&mut h);
    h.put("/usr/lib/cron/tabs/derm-max", dir(0, 0o700));
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601);
    assert!(
        done.failures
            .iter()
            .any(|f| f.contains("/usr/lib/cron/tabs/derm-max")),
        "{done:?}"
    );
    assert!(h.files[CRON_DENY].contains("derm-max"), "the line stays");
    assert!(h.files[AT_DENY].contains("derm-max"), "the at line stays");

    // The last account's undo too.
    let one = [("derm-max", 601, HOME)];
    let mut h = installed();
    plant(&mut h);
    let done = run_uninstall(&mut h, &spec(&one));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(h.lstat("/usr/lib/cron/tabs/derm-max").is_none());
    assert!(h.lstat(&format!("{jobs}/a00001")).is_none());
}

/// G2a item 5, review M1 and N2: an undo that cannot tell whether the
/// account's crontab or `at` jobs are gone keeps both deny lines and says
/// why. Only "not found" means gone: a permission error reading
/// `tabs/<name>`, the `jobs/` listing or one job, or an `rm` that fails,
/// is named, with the error, and the lines stay. For one account of two
/// and for the last.
#[test]
fn e5b_m1_the_undo_keeps_the_deny_lines_when_it_cannot_tell() {
    const EPERM: &str = "Operation not permitted (os error 1)";
    let accts = [("derm-max", 601, HOME), ("derm-ada", 602, ADA)];
    let one = [("derm-max", 601, HOME)];
    let jobs = "/usr/lib/cron/jobs";
    let tab = "/usr/lib/cron/tabs/derm-max";
    let job = format!("{jobs}/a00001");
    let plant = |h: &mut Stub| {
        h.put(tab, file(0, 0o600));
        h.put(jobs, dir(1, 0o755));
        h.put(&job, file(601, 0o700));
    };
    let rm_fails = format!("/bin/rm -f {tab}");
    // (what breaks, the path the failure must name, the words it must hold)
    let cases: [(&str, &str, &str); 4] = [
        ("tab", tab, "Operation not permitted"),
        ("jobs", jobs, "Operation not permitted"),
        ("job", &job, "Operation not permitted"),
        ("rm", tab, "Operation not permitted"),
    ];
    for last in [false, true] {
        for (what, path, words) in cases {
            let mut h = if last { installed() } else { installed_two() };
            plant(&mut h);
            match what {
                "tab" => {
                    h.denied.insert(tab.into(), EPERM.into());
                }
                "jobs" => {
                    h.denied.insert(jobs.into(), EPERM.into());
                }
                "job" => {
                    h.denied.insert(job.clone(), EPERM.into());
                }
                _ => h.reply(&rm_fails, 1, &format!("rm: {tab}: {EPERM}")),
            }
            let done = if last {
                run_uninstall(&mut h, &spec(&one))
            } else {
                run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601)
            };
            let hit = done
                .failures
                .iter()
                .find(|f| f.contains(path) && f.contains(words));
            assert!(hit.is_some(), "last {last}, {what}: {done:?}");
            assert!(
                hit.unwrap().contains("deny lines kept"),
                "last {last}, {what}: says why: {done:?}"
            );
            for deny in [CRON_DENY, AT_DENY] {
                assert!(
                    h.files[deny].lines().any(|l| l == "derm-max"),
                    "last {last}, {what}: {deny} keeps derm-max: {:?}",
                    h.files[deny]
                );
            }
        }
    }
}

#[test]
fn removing_the_last_account_removes_the_shared_parts_too() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    let done = run_uninstall_account(&mut h, &spec(&accts), "derm-max", 601);
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    for p in [HOME, PF_DAEMON_PLIST, PF_TOKEN_FILE]
        .into_iter()
        .chain(ROOTS)
    {
        assert!(h.lstat(p).is_none(), "{p} left");
    }
    assert!(h.calls.iter().any(|c| c.contains("dseditgroup -o delete")));
}

#[test]
fn the_install_marks_the_account_as_derms() {
    // Part 2's `-addUser` carried no mark (Look out 6).
    let mut h = install_host();
    run_install(&mut h, &install_spec(None)).unwrap();
    assert!(
        h.calls
            .iter()
            .any(|c| c.contains("sysadminctl -addUser derm-max -fullName derm agent max -UID 601")),
        "{:?}",
        h.calls
    );
    assert_eq!(h.users["derm-max"], (601, "derm agent max".to_string()));
}

#[test]
fn a_failed_visudo_check_leaves_no_derm_new_file() {
    // Part 2 left `<sudoers>.derm-new` behind (Look out 9).
    let tmp = "/private/etc/sudoers.d/derm-tony.derm-new";
    let mut h = install_host();
    h.reply(&format!("/usr/sbin/visudo -cf {tmp}"), 1, "syntax error");
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    assert!(e.contains("visudo"), "{e}");
    assert!(h.lstat(tmp).is_none(), "{tmp} left behind");
    assert!(h.calls.contains(&format!("root: /bin/rm -f {tmp}")));
    assert!(!h.calls.iter().any(|c| c.contains("/bin/mv")));
    // And when the move fails.
    let mut h = install_host();
    h.reply(
        &format!("/bin/mv -f {tmp} /private/etc/sudoers.d/derm-tony"),
        1,
        "denied",
    );
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(h.lstat(tmp).is_none(), "{tmp} left behind");
}

#[test]
fn dscls_answers_are_read_as_gone_ours_or_not_ours() {
    let n = "derm-max";
    assert_eq!(account_existing(56, DSCL_NOT_FOUND, n, 601), Existing::Gone);
    assert_eq!(
        account_existing(0, &dscl_user("derm agent max", 601), n, 601),
        Existing::Ours
    );
    // The single-line form too (a value with no white space is printed on
    // the key's line; I).
    assert_eq!(
        account_existing(0, "RealName: x\nUniqueID: 601\n", n, 601),
        Existing::NotOurs(
            "derm-max: RealName \"x\" is not \"derm agent max\": not derm's account".into()
        )
    );
    for (code, out) in [
        (0, dscl_user("derm agent max", 602)),
        (0, dscl_user("derm agent maxi", 601)),
        (0, "UniqueID: 601\n".to_string()),
        (
            0,
            dscl_user("derm agent max", 601) + "RealName:\n derm agent max\n",
        ),
        (1, "eDSPermissionError\n".to_string()),
        (0, String::new()),
    ] {
        assert!(
            matches!(account_existing(code, &out, n, 601), Existing::NotOurs(_)),
            "{code} {out:?}"
        );
    }
}

#[test]
fn agents_check_runs_the_probes_as_the_account_and_reads_them_against_the_person() {
    use super::super::probe::probe_line;
    use super::super::{Probes, Verdict};
    let open = Probes {
        tcp4: true,
        tcp6: true,
        udp_other: true,
        dns_udp: true,
        dns_tcp: true,
    };
    let derm = "/usr/local/lib/derm/bin/derm";
    let mut h = Stub::mac();
    h.reply(
        &format!("{derm} agents macos-probe"),
        0,
        &format!("{}\n", probe_line(&Probes::default())),
    );
    let v = agents_check(&mut h, 601, derm, &open);
    assert!(matches!(v, Verdict::Start { .. }), "{v:?}");
    assert_eq!(h.calls, [format!("601: {derm} agents macos-probe")]);
    // The account reaches out: refused, naming the probe.
    let mut h = Stub::mac();
    let leak = Probes {
        tcp4: true,
        ..Probes::default()
    };
    h.reply(&format!("{derm} agents macos-probe"), 0, &probe_line(&leak));
    let Verdict::Refuse(why) = agents_check(&mut h, 601, derm, &open) else {
        panic!("an open account passed")
    };
    assert!(why.contains("IPv4"), "{why}");
    // The account's run failed or printed something else: refused.
    for (code, out) in [(1, String::new()), (0, "garbage\n".to_string())] {
        let mut h = Stub::mac();
        h.reply(&format!("{derm} agents macos-probe"), code, &out);
        assert!(matches!(
            agents_check(&mut h, 601, derm, &open),
            Verdict::Refuse(_)
        ));
    }
    // A derm that is not the root copy is never run as the account.
    let mut h = Stub::mac();
    assert!(matches!(
        agents_check(&mut h, 601, "/opt/homebrew/bin/derm", &open),
        Verdict::Refuse(_)
    ));
    assert!(h.calls.is_empty());
}

#[test]
fn the_installer_copies_the_root_helper_and_the_undo_checks_it() {
    // Part 2 copied only `bin/derm`; C5's sudoers rule names the helper
    // (Look out 3).
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Max",
            "--derm",
            derm,
        ],
    );
    assert_eq!(code, 0, "{err}");
    // From root's own copy of --derm (fix 4, review 3 L1).
    let src = out
        .split(&format!("{derm} to "))
        .nth(1)
        .and_then(|r| r.split("/derm, ").next())
        .unwrap();
    assert!(src.starts_with("/usr/local/lib/derm/.install."), "{src}");
    assert!(
        out.contains(&format!(
            "$ /usr/bin/install -o root -g wheel -m 0755 {src}/derm {HELPER}"
        )),
        "{out}"
    );
    assert!(out.contains(&format!(
        "sha256 of /usr/local/lib/derm/bin/derm, {HELPER} and"
    )));
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/macos/agent-user/uninstall.sh"),
    )
    .unwrap();
    assert!(text.contains("ROOT_HELPER=$ROOT_LIB/bin/derm-macos-account"));
    assert!(text.contains("\"$ROOT_DERM\" \"$ROOT_HELPER\" \"$ROOT_UNDO\""));
}

#[test]
fn the_uninstaller_removes_the_ssh_file_only_after_the_last_account() {
    // Part 2 removed C9's file first, with any account.
    let (code, out, err) = script("uninstall.sh", &["--dry-run", "--account", "max"]);
    assert_eq!(code, 0, "{err}");
    let derm_step = out.find("agents macos-uninstall").unwrap();
    let ssh_step = out.find("SSH (contract C9)").unwrap();
    assert!(derm_step < ssh_step, "{out}");
    assert!(out.contains("only when that was the last account"), "{out}");
}

/// Removing an account signs nothing out at the vendor, so the undo says how to
/// do that first, before it asks to go ahead, in the words of Linux's undo.
#[test]
fn the_uninstaller_says_that_the_sign_ins_stay_live_as_linuxs_does() {
    let linux = include_str!("../../../../../../packaging/linux/agent-user/uninstall-account.sh")
        .lines()
        .find_map(|l| {
            l.strip_prefix("echo \"")
                .filter(|l| l.contains("stay live"))
        })
        .and_then(|l| l.strip_suffix('"'))
        .unwrap()
        .replace("\\\"", "\"")
        .replace("$SLUG", "max");
    assert!(linux.contains("derm agents logout claude-code --account max"));
    let (code, out, err) = script("uninstall.sh", &["--dry-run", "--account", "max"]);
    assert_eq!(code, 0, "{err}");
    let at = |words: &str| {
        out.lines()
            .position(|l| l.contains(words))
            .unwrap_or_else(|| panic!("no {words:?} in {out}"))
    };
    let said = at("Its sign-ins stay live at the vendor");
    assert_eq!(out.lines().nth(said), Some(linux.as_str()));
    assert!(
        at("This removes the agent account derm-max") < said,
        "{out}"
    );
    assert!(said < at("agents macos-uninstall"), "{out}");
}

#[cfg(unix)]
mod system_host {
    use super::super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("derm-b2p3-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_real_host_runs_argv_with_a_clean_environment_and_stdin() {
        let mut h = SystemHost { session: NoSession };
        let r = h.run(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "read x; echo \"got $x\"; echo \"home=${HOME:-none}\" >&2; exit 3".into(),
            ],
            Some("hello\n"),
        );
        assert_eq!(r.code, 3);
        assert!(
            r.out.contains("got hello") && r.out.contains("home=none"),
            "{r:?}"
        );
        // A relative program is refused, never looked up on PATH.
        assert_ne!(
            h.run(&["sh".into(), "-c".into(), "true".into()], None).code,
            0
        );
    }

    #[test]
    fn the_real_host_reads_links_as_links_and_never_writes_through_one() {
        let d = tmp("host");
        let f = d.join("f");
        let l = d.join("l");
        std::fs::write(&f, "text").unwrap();
        std::os::unix::fs::symlink(&f, &l).unwrap();
        let mut h = SystemHost { session: NoSession };
        let (f, l) = (f.to_str().unwrap(), l.to_str().unwrap());
        let s = h.lstat(l).unwrap();
        assert!(s.link && !s.dir);
        assert!(!h.lstat(f).unwrap().link);
        assert!(h.lstat(d.join("none").to_str().unwrap()).is_none());
        assert_eq!(h.read(f).as_deref(), Some("text"));
        assert_eq!(h.read(l), None, "read through a link");
        assert!(h.write(l, "x", 0o644).is_err());
        assert_eq!(std::fs::read_to_string(f).unwrap(), "text");
        let n = d.join("n");
        h.write(n.to_str().unwrap(), "new\n", 0o640).unwrap();
        assert_eq!(std::fs::read_to_string(&n).unwrap(), "new\n");
        assert_eq!(
            std::fs::metadata(&n).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        h.write(f, "replaced", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(f).unwrap(), "replaced");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// G2a line 2: a deny file is the system's own, so derm's rewrite keeps
    /// the owner, the group and the mode it had. A file not there yet is
    /// made root's 0644, and a link is never written through.
    #[test]
    fn g2a_2_a_rewrite_keeps_the_files_owner_group_and_mode() {
        use std::os::unix::fs::MetadataExt;
        let d = tmp("g2a2-rewrite");
        let f = d.join("cron.deny");
        std::fs::write(&f, "Guest\nderm-max\n").unwrap();
        // Only root can give a file away, so only as root are the owner and
        // the group ones the new file would not have by itself.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&f, Some(1), Some(3)).unwrap();
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let had = std::fs::metadata(&f).unwrap();
        let mut h = SystemHost { session: NoSession };
        h.rewrite(f.to_str().unwrap(), "Guest\n").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "Guest\n");
        let has = std::fs::metadata(&f).unwrap();
        assert_eq!(
            (has.uid(), has.gid(), has.mode() & 0o7777),
            (had.uid(), had.gid(), 0o640)
        );
        let new = d.join("at.deny");
        h.rewrite(new.to_str().unwrap(), "derm-max\n").unwrap();
        assert_eq!(
            std::fs::metadata(&new).unwrap().permissions().mode() & 0o7777,
            0o644
        );
        let l = d.join("link");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(h.rewrite(l.to_str().unwrap(), "x").is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "Guest\n");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 3, "a file is left");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// G2a line 2: an undo killed between its new file and the rename leaves
    /// `<path>.derm-tmp`; the next run writes over it, or it would stop every
    /// later one. Anything else of that name is not derm's: refused, named
    /// and left.
    #[test]
    fn g2a_2_a_new_file_a_killed_run_left_does_not_stop_the_next() {
        let d = tmp("g2a2-stale");
        let (f, new) = (d.join("at.deny"), d.join("at.deny.derm-tmp"));
        std::fs::write(&f, "derm-max\n").unwrap();
        std::fs::write(&new, "derm-m").unwrap();
        let mut h = SystemHost { session: NoSession };
        h.write(f.to_str().unwrap(), "", 0o644).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "");
        assert!(!new.exists());
        let other = d.join("other");
        std::fs::write(&other, "kept").unwrap();
        std::os::unix::fs::symlink(&other, &new).unwrap();
        let e = h.write(f.to_str().unwrap(), "x", 0o644).unwrap_err();
        assert!(e.contains("at.deny.derm-tmp"), "{e}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "kept");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "");
        assert!(std::fs::symlink_metadata(&new).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn without_lane_b1s_session_drop_nothing_runs_as_the_account() {
        let mut h = SystemHost { session: NoSession };
        let r = h.run_as_account(601, &["/usr/bin/true".into()], None);
        assert_ne!(r.code, 0);
        assert!(
            r.out.contains("SessionCreate") && r.out.contains("lane B1"),
            "{r:?}"
        );
    }
}

/// Fix 1a (review 1 L1): the installer refuses a label with a space at
/// either end before anything (derm's root copy refuses the rest of what
/// `registry::label_ok` refuses, before the account's first change).
#[test]
fn fix1a_the_installer_refuses_a_label_with_a_space_at_either_end() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    for label in [" Max", "Max "] {
        let (code, out, err) = script(
            "install.sh",
            &[
                "--dry-run",
                "--account",
                "max",
                "--subscription",
                label,
                "--derm",
                derm,
            ],
        );
        assert_eq!(code, 1, "{label:?}: {out}");
        assert!(err.contains("no space at either end"), "{err}");
        assert!(!out.contains("macos-install"), "{out}");
    }
}

/// Fix 1a (review 1 L2): the real host's lock refuses a folder that is not
/// root's alone (here a temp folder: world-writable `/tmp` on Linux, the
/// caller's own on macOS) and leaves no file there.
#[cfg(unix)]
#[test]
fn fix1a_the_real_lock_refuses_a_folder_that_is_not_roots_alone() {
    // By its real path: on macOS `temp_dir()` is under `/var`, a link to
    // `/private/var`, which would refuse as "a link" before the check this
    // test is named for (re-review N1, rust-macos at `33225e3`).
    let d = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("derm-fix1a-lock-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let path = d.join("agents.lock");
    let mut host = SystemHost { session: NoSession };
    let e = host.lock(path.to_str().unwrap()).unwrap_err();
    assert!(e.contains("root"), "{e}");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Fix 4 (review 3 L1): `/usr/bin/install` gives the copy it makes its
/// source's ACL (file_cmds-479 `install/xinstall.c:1203`) before the next
/// line's `chmod -N` clears it, so a `--derm` of the person's with an ACL
/// that lets them write could hand one of their processes a descriptor on
/// the root helper. Root first copies `--derm` and the undo by a redirect
/// (a file the shell makes carries no ACL) into a folder only root can
/// open, installs every root copy from there, and removes it after.
#[test]
fn f4_the_installer_installs_no_root_copy_from_the_persons_file() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Max",
            "--derm",
            derm,
        ],
    );
    assert_eq!(code, 0, "{err}");
    let cmds: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("   $ "))
        .collect();
    let mk = cmds
        .iter()
        .position(|c| c.starts_with("/bin/mkdir -m 0700 /usr/local/lib/derm/.install."))
        .unwrap_or_else(|| panic!("no root-only folder: {out}"));
    let src = cmds[mk].rsplit(' ').next().unwrap();
    let tail = src.strip_prefix("/usr/local/lib/derm/.install.").unwrap();
    assert!(
        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()),
        "{src}"
    );
    assert!(
        out.contains(&format!(
            "   by redirect (no ACL rides along): {derm} to {src}/derm, "
        )),
        "{out}"
    );
    let files: Vec<(usize, &str)> = cmds
        .iter()
        .enumerate()
        .filter(|(_, c)| c.starts_with("/usr/bin/install ") && !c.contains(" -d "))
        .map(|(i, c)| (i, *c))
        .collect();
    assert_eq!(files.len(), 3, "{files:?}");
    for (to, (i, c)) in [
        "/usr/local/lib/derm/bin/derm",
        "/usr/local/lib/derm/bin/derm-macos-account",
        "/usr/local/lib/derm/agent-user/uninstall.sh",
    ]
    .iter()
    .zip(&files)
    {
        let from = if to.ends_with("uninstall.sh") {
            "uninstall.sh"
        } else {
            "derm"
        };
        assert_eq!(
            *c,
            format!("/usr/bin/install -o root -g wheel -m 0755 {src}/{from} {to}"),
            "the root copy is installed from root's own copy"
        );
        assert!(mk < *i);
        assert!(!c.contains(derm), "{c}");
    }
    let rm = cmds
        .iter()
        .position(|c| *c == format!("/bin/rm -f {src}/derm {src}/uninstall.sh"))
        .unwrap_or_else(|| panic!("root's copies stay: {out}"));
    assert_eq!(cmds[rm + 1], format!("/bin/rmdir {src}"));
    assert!(files[2].0 < rm);
}

/// Fix 3b (review 1 P4C-2): `/usr/bin/install` copies a source's ACL and
/// extended attributes (file_cmds-479 `install/xinstall.c:1124`, `:1203`),
/// so the installer clears any ACL on the three root copies right after it
/// makes them and before it reads their sha256s.
#[test]
fn f3b_the_installer_clears_the_root_copies_acls_before_their_sha256s() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &[
            "--dry-run",
            "--account",
            "max",
            "--subscription",
            "Max",
            "--derm",
            derm,
        ],
    );
    assert_eq!(code, 0, "{err}");
    let cmds: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("   $ "))
        .collect();
    let undo = cmds
        .iter()
        .position(|c| c.ends_with(" /usr/local/lib/derm/agent-user/uninstall.sh"))
        .unwrap();
    assert_eq!(
        cmds[undo + 1],
        "/bin/chmod -N /usr/local/lib/derm/bin/derm /usr/local/lib/derm/bin/derm-macos-account /usr/local/lib/derm/agent-user/uninstall.sh"
    );
    let sums = out.find("sha256 of /usr/local/lib/derm/bin/derm").unwrap();
    assert!(out.find("/bin/chmod -N").unwrap() < sums, "{out}");
}

// ---- M1-1: sysadminctl's exit 0 is not success. Written before the fix.

const ADD_MAX: &str = "/usr/sbin/sysadminctl -addUser derm-max -fullName derm agent max -UID 601 \
                       -GID 601 -shell /usr/bin/false -home /private/var/lib/derm/agents/max -password -";

/// The line the installer gave `sysadminctl` on stdin.
fn add_password(h: &Stub) -> String {
    h.stdins[0].strip_suffix('\n').unwrap().to_string()
}

#[test]
fn m11_the_account_gets_a_password_a_strict_policy_takes_on_stdin_only() {
    let mut h = install_host();
    let done = run_install(&mut h, &install_spec(None)).unwrap();
    let pw = add_password(&h);
    assert!(pw.len() >= 32 && pw.len() < 128, "{} long", pw.len());
    assert!(pw.bytes().any(|b| b.is_ascii_lowercase()));
    assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
    assert!(pw.bytes().any(|b| b.is_ascii_digit()));
    assert!(pw.bytes().any(|b| b.is_ascii_punctuation()));
    // No repeat and no run ("aa", "ab", "21"), which stricter policies refuse.
    assert!(pw.as_bytes().windows(2).all(|w| w[0].abs_diff(w[1]) > 1));
    assert!(h.calls.contains(&format!("root: {ADD_MAX}")));
    for text in h.calls.iter().chain(&done).chain(h.files.values()) {
        assert!(!text.contains(&pw), "the password is in a recorded text");
    }
    // Another install, another password.
    let mut h2 = install_host();
    run_install(&mut h2, &install_spec(None)).unwrap();
    assert_ne!(pw, add_password(&h2));
}

#[test]
fn m11_an_add_that_exits_0_and_makes_no_record_stops_the_install() {
    let mut h = install_host();
    h.reply(ADD_MAX, 0, ADD_5402);
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    assert!(
        e.contains("sysadminctl -addUser") && e.contains("no record"),
        "{e}"
    );
    // What sysadminctl said reaches the person.
    assert!(e.contains("(5402)"), "{e}");
    for after in ["pwpolicy", "mkdir", "security", "visudo"] {
        assert!(!h.calls.iter().any(|c| c.contains(after)), "{after} ran");
    }
}

#[test]
fn m11_an_add_whose_tool_echoes_the_password_does_not_put_it_in_the_error() {
    struct Echo(Stub);
    impl Host for Echo {
        fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
            let mut r = self.0.run(argv, stdin);
            if argv[1] == "-addUser" {
                r = Ran {
                    code: 1,
                    out: format!("refused: {}", stdin.unwrap()),
                };
            }
            r
        }
        fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
            self.0.run_as_account(uid, argv, stdin)
        }
        fn lstat(&self, path: &str) -> Option<Stat> {
            self.0.lstat(path)
        }
        fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
            self.0.lstat_checked(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.0.read(path)
        }
        fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
            self.0.write(path, text, mode)
        }
        fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
            self.0.lock(path)
        }
        fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
            self.0.list_dir(path)
        }
    }
    let mut h = Echo(install_host());
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    let pw = add_password(&h.0);
    assert!(pw.len() >= 32);
    assert!(e.contains("refused: ") && !e.contains(&pw), "leaked");
}

#[test]
fn m11_a_record_that_is_not_the_one_asked_for_stops_before_the_disable() {
    const READ: &str = "/usr/bin/dscl . -read /Users/derm-max RealName UniqueID \
                        PrimaryGroupID NFSHomeDirectory UserShell";
    let good = "NFSHomeDirectory: /private/var/lib/derm/agents/max\nPrimaryGroupID: 601\n\
                RealName:\n derm agent max\nUniqueID: 601\nUserShell: /usr/bin/false\n";
    let mut h = install_host();
    h.reply(READ, 0, good);
    run_install(&mut h, &install_spec(None)).unwrap();
    for (from, to) in [
        ("UniqueID: 601", "UniqueID: 502"),
        ("derm agent max", "Max Smith"),
        ("PrimaryGroupID: 601", "PrimaryGroupID: 20"),
        ("/private/var/lib/derm/agents/max", "/Users/derm-max"),
        ("UserShell: /usr/bin/false", "UserShell: /bin/zsh"),
        ("UserShell: /usr/bin/false\n", "No such key: UserShell\n"),
    ] {
        let mut h = install_host();
        h.reply(READ, 0, &good.replace(from, to));
        let e = run_install(&mut h, &install_spec(None)).unwrap_err();
        assert!(e.contains("derm-max"), "{to}: {e}");
        assert!(!h.calls.iter().any(|c| c.contains("pwpolicy")), "{to}");
    }
    // A read that fails is not a record either.
    let mut h = install_host();
    h.reply(READ, 1, "eDSPermissionError\n");
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("pwpolicy")));
}

#[test]
fn m11_a_disable_that_exits_0_and_does_not_hold_stops_the_install() {
    let mut h = install_host();
    h.reply("/usr/bin/pwpolicy -u derm-max -disableuser", 0, "");
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    assert!(e.contains("not disabled"), "{e}");
    // Each read on its own: both must say it.
    for (argv, out) in [
        (
            "/usr/bin/pwpolicy -u derm-max -authentication-allowed",
            "Policy allows user <derm-max> to authenticate\n",
        ),
        (
            "/usr/bin/dsmemberutil checkmembership -U derm-max -G com.apple.access_disabled",
            "user is not a member of the group\n",
        ),
    ] {
        for code in [0, 1] {
            let mut h = install_host();
            h.reply(argv, code, if code == 0 { out } else { "" });
            let e = run_install(&mut h, &install_spec(None)).unwrap_err();
            assert!(e.contains("not disabled"), "{argv}: {e}");
            assert!(!h.calls.iter().any(|c| c.contains("mkdir")), "{argv}");
        }
    }
}

#[test]
fn m11_a_delete_that_exits_0_and_leaves_the_record_keeps_the_undo() {
    const DEL: &str = "/usr/sbin/sysadminctl -deleteUser derm-max -secure";
    let accts = [("derm-max", 601, HOME)];
    // Exit 0 and exit 255: the record decides.
    for code in [0, 255] {
        let mut h = installed();
        h.reply(DEL, code, "");
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(
            done.failures
                .iter()
                .any(|f| f.contains("derm-max is still there")),
            "{done:?}"
        );
        // The walls on an account that exists, and what the undo runs from.
        for p in [
            PF_DAEMON_PLIST,
            PF_TOKEN_FILE,
            "/private/etc/derm",
            "/usr/local/lib/derm",
        ] {
            assert!(h.lstat(p).is_some(), "{p} removed");
        }
        assert!(h.files[CRON_DENY].contains("derm-max"));
        assert!(h.groups.contains("derm-agents"));
        assert!(!h.calls.iter().any(|c| c.contains("/sbin/pfctl")));
        // The undo again, with a delete that works, finishes.
        h.replies.remove(DEL);
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
        assert!(h.lstat("/private/etc/derm").is_none());
        assert_eq!(h.files[AT_DENY], "");
    }
    // One of two: its uid stays in the anchor and its deny lines stay.
    let two = [("derm-max", 601, HOME), ("derm-ada", 602, ADA)];
    let mut h = installed_two();
    h.reply(DEL, 0, "");
    let done = run_uninstall_account(&mut h, &spec_two(&two), "derm-max", 601);
    assert!(!done.failures.is_empty());
    assert!(h.files[PF_ANCHOR_FILE].contains("601"));
    assert!(h.files[AT_DENY].contains("derm-max"));
}

#[test]
fn m11_a_read_after_the_delete_that_cannot_be_understood_is_not_gone() {
    /// After the delete, dscl answers with an error that is not "not found".
    struct Blind(Stub, bool);
    impl Host for Blind {
        fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
            self.1 |= argv[1] == "-deleteUser";
            if self.1 && argv[0] == DSCL {
                return Ran {
                    code: 1,
                    out: "Data source (.) is not valid.\n".into(),
                };
            }
            self.0.run(argv, stdin)
        }
        fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
            self.0.run_as_account(uid, argv, stdin)
        }
        fn lstat(&self, path: &str) -> Option<Stat> {
            self.0.lstat(path)
        }
        fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
            self.0.lstat_checked(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.0.read(path)
        }
        fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
            self.0.write(path, text, mode)
        }
        fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
            self.0.lock(path)
        }
        fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
            self.0.list_dir(path)
        }
    }
    let accts = [("derm-max", 601, HOME)];
    let mut h = Blind(installed(), false);
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(
        done.failures.iter().any(|f| f.contains("is not valid")),
        "{done:?}"
    );
    assert!(h.lstat("/private/etc/derm").is_some());
    assert!(h.lstat("/usr/local/lib/derm").is_some());
}

/// M1-1's next stop, found by root-macos's run of the whole installer (CI
/// run 47679421864: "/private/var/lib/derm is not there"): on a Mac where
/// derm was never installed nothing had made the homes' parents, which the
/// stand-in always had.
#[test]
fn m11b_the_first_install_makes_the_homes_parents_as_roots() {
    let mut h = install_host();
    h.stat.remove("/private/var/lib/derm");
    h.stat.remove("/private/var/lib/derm/agents");
    run_install(&mut h, &install_spec(None)).unwrap();
    for d in ["/private/var/lib/derm", "/private/var/lib/derm/agents"] {
        assert_eq!(h.lstat(d), Some(dir(0, 0o755)), "{d}");
    }
    assert_eq!(h.lstat(HOME), Some(dir(601, 0o700)));
    // Never below a folder that is not root's alone, and never through a link.
    for st in [dir(0, 0o777), dir(501, 0o755), link()] {
        let mut h = install_host();
        h.stat.remove("/private/var/lib/derm");
        h.stat.remove("/private/var/lib/derm/agents");
        h.put("/private/var/lib", st);
        assert!(run_install(&mut h, &install_spec(None)).is_err());
        assert!(!h.calls.iter().any(|c| c.contains("/bin/mkdir")), "{st:?}");
    }
    let mut h = install_host();
    h.stat.remove("/private/var/lib/derm/agents");
    h.put("/private/var/lib/derm", link());
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("/bin/mkdir")));
}

/// The LaunchDaemon's line writes `pfctl -E`'s token into
/// `/private/var/db/derm`, which nothing had made: the shell's redirect
/// fails and pf is never enabled, with `launchctl bootstrap` exiting 0
/// (root-macos's pf check after the install, red before this).
#[test]
fn m11c_the_first_install_makes_the_pf_tokens_folder_before_its_daemon_starts() {
    let mut h = install_host();
    h.stat.remove("/private/var/db/derm");
    run_install(&mut h, &install_spec(None)).unwrap();
    assert_eq!(h.lstat("/private/var/db/derm"), Some(dir(0, 0o755)));
    let pos = |needle: &str| h.calls.iter().position(|c| c.contains(needle)).unwrap();
    assert!(pos("/bin/mkdir -m 0755 /private/var/db/derm") < pos("launchctl bootstrap system"));
    // A link, or a folder others can change, there already: nothing starts.
    for st in [link(), dir(501, 0o755), dir(0, 0o777)] {
        let mut h = install_host();
        h.put("/private/var/db/derm", st);
        assert!(run_install(&mut h, &install_spec(None)).is_err(), "{st:?}");
        assert!(!h.calls.iter().any(|c| c.contains("bootstrap")), "{st:?}");
    }
}

// ---- M1-1's review (R1, R3): pf is read, never assumed.

#[test]
fn m12_an_install_whose_pf_did_not_come_up_stops_before_the_account() {
    // The daemon's line failed: nothing, or pfctl's own error, in the file
    // the shell made anyway.
    for prints in ["", "pfctl: /dev/pf: Operation not permitted\n"] {
        let mut h = install_host();
        h.pf_daemon_prints = Some(prints.into());
        let e = run_install(&mut h, &install_spec(None)).unwrap_err();
        assert!(e.contains("pf is not up"), "{e}");
        assert!(h.pauses > 10 && h.pauses < 60, "{} waits", h.pauses);
        for after in ["dseditgroup", "sysadminctl", "visudo"] {
            assert!(!h.calls.iter().any(|c| c.contains(after)), "{after} ran");
        }
    }
    // Up at once: no wait.
    let mut h = install_host();
    run_install(&mut h, &install_spec(None)).unwrap();
    assert_eq!(h.pauses, 0);
}

#[test]
fn m12_a_second_install_starts_the_daemon_again_unless_pf_is_really_up() {
    let second = |h: &mut Stub| {
        let mut spec = install_spec(None);
        spec.group_exists = true;
        run_install(h, &spec).unwrap();
        h.calls.iter().any(|c| c.contains("launchctl bootstrap"))
    };
    let mut h = install_host();
    h.pf_daemon();
    assert!(!second(&mut h), "pf was up");
    // A file with no token; a token of before a reboot or a `pfctl -d`.
    for (text, refs) in [
        ("", vec![]),
        ("", vec!["77".to_string()]),
        ("Token : 12345\n", vec![]),
        ("Token : 12345\n", vec!["123456".to_string()]),
    ] {
        let mut h = install_host();
        h.files.insert(PF_TOKEN_FILE.into(), text.into());
        h.put(PF_TOKEN_FILE, file(0, 0o600));
        h.pf_refs = refs;
        assert!(second(&mut h), "{text:?}");
    }
}

/// `pfctl -X` of a token whose pf someone turned off (V by run, CI run
/// 47683178483: exit 1, "pfctl: pf not enabled"): nothing is held, so the
/// undo goes on and finishes.
#[test]
fn m12_the_undo_finishes_when_someone_turned_pf_off() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.reply(
        "/sbin/pfctl -X 8313395401379684833",
        1,
        &format!("{ALTQ}pfctl: pf not enabled\n"),
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(h.lstat("/private/etc/derm").is_none());
}

/// M12-3: an install that starts the daemon again while pf holds its old
/// reference releases that one, so the undo's release of the last token
/// lets pf go off.
#[test]
fn m12_3_a_restarted_daemon_leaves_one_reference() {
    let mut h = install_host();
    h.files.insert(PF_TOKEN_FILE.into(), "Token : 77\n".into());
    h.put(PF_TOKEN_FILE, file(0, 0o600));
    h.pf_refs = vec!["78".into()];
    let mut spec = install_spec(None);
    spec.group_exists = true;
    run_install(&mut h, &spec).unwrap();
    let pos = |n: &str| h.calls.iter().position(|c| c.contains(n)).expect(n);
    assert!(pos("launchctl bootstrap") < pos("/sbin/pfctl -X 77"));
    // A first install has no old one, and the new one is never released.
    let mut h = install_host();
    run_install(&mut h, &install_spec(None)).unwrap();
    assert!(!h.calls.iter().any(|c| c.contains("pfctl -X")));
}

// ---- G2a line 2 (M1-5): the order of the last account's undo. Red first.
//
// The cause, by run on a Mac with SIP on and by read: the undo removed derm's
// own program and then wrote the deny files itself. macOS names a program
// that asks for a protected place by its path, and the kernel gives that path
// only while it leads to something (`proc_pidpathinfo_internal` looks it up
// again and returns the error: xnu-12377.121.6 `bsd/kern/proc_info.c:1437`).
// With the file gone `tccd` read "No such file or directory" and refused the
// write. The undo stopped there, before the SSH file, with its script gone.

const ROOT_DERM: &str = "/usr/local/lib/derm/bin/derm";
/// What a second run of the undo needs: derm's root copy, the undo, what the
/// undo checks both by, the registry and the person's record.
const SECOND_RUN: [&str; 5] = [
    ROOT_DERM,
    "/usr/local/lib/derm/agent-user/uninstall.sh",
    "/private/etc/derm/install.sha256",
    "/private/etc/derm/agents.json",
    "/private/etc/derm/person",
];
const SUDOERS: &str = "/private/etc/sudoers.d/derm-tony";
const TAB: &str = "/usr/lib/cron/tabs/derm-max";
const JOB: &str = "/usr/lib/cron/jobs/a00001";

/// `h` with everything else an undo may find: derm's own files, the SSH
/// file, and a crontab and an `at` job of derm-max's.
fn with_the_rest(mut h: Stub) -> Stub {
    for p in SECOND_RUN {
        h.put(p, file(0, 0o644));
    }
    for d in ["/private/etc/ssh", "/private/etc/ssh/sshd_config.d"] {
        h.put(d, dir(0, 0o755));
    }
    for p in [SSHD_DROPIN, CRON_DENY, AT_DENY] {
        h.put(p, file(0, 0o644));
    }
    h.put(TAB, file(0, 0o600));
    h.put("/usr/lib/cron/jobs", dir(1, 0o755));
    h.put(JOB, file(601, 0o700));
    h
}

/// Every command that changes something and every write of derm's own, in
/// the order they were made (the reads, `dscl . -read` and `test`, left out).
fn changes(h: &Stub) -> Vec<String> {
    h.acts
        .iter()
        .filter(|a| !a.starts_with("/usr/bin/dscl ") && !a.starts_with("/bin/test "))
        .cloned()
        .collect()
}

/// What the last account's undo changes, in order.
fn last_undo() -> Vec<String> {
    let acl = "group:derm-agents deny list,search,readattr,readextattr,readsecurity";
    vec![
        // The account. While it is there, nothing below goes (M1-1).
        "/bin/launchctl bootout user/601".into(),
        "/usr/sbin/sysadminctl -deleteUser derm-max -secure".into(),
        format!("/bin/rm -rf {HOME}"),
        // What macOS may refuse: derm's own writes, by a program that is
        // still there, and the SSH file.
        format!("/bin/rm -f {TAB}"),
        format!("/bin/rm -f {JOB}"),
        format!("rewrite {CRON_DENY}"),
        format!("rewrite {AT_DENY}"),
        format!("/bin/rm -f {SSHD_DROPIN}"),
        // What the accounts shared; the sudoers rule before the folder it
        // names.
        "/usr/sbin/dseditgroup -o delete derm-agents".into(),
        format!("/bin/chmod -a {acl} /Users/tony"),
        format!("/bin/launchctl bootout system/{PF_DAEMON_LABEL}"),
        format!("/bin/rm -f {PF_DAEMON_PLIST}"),
        format!("/sbin/pfctl -a {PF_ANCHOR} -F all"),
        "/sbin/pfctl -X 8313395401379684833".into(),
        format!("/bin/rm -f {PF_TOKEN_FILE}"),
        format!("/bin/rm -f {SUDOERS}"),
        // derm's folders: the registry's next to last, its program's last.
        "/bin/rm -rf /private/var/lib/derm".into(),
        "/bin/rm -rf /private/var/db/derm".into(),
        "/bin/rm -rf /private/etc/derm".into(),
        "/bin/rm -rf /usr/local/lib/derm".into(),
    ]
}

/// Nothing an install made is left, and the person's own lines are.
fn nothing_left(h: &Stub) {
    for p in [
        HOME,
        TAB,
        JOB,
        SSHD_DROPIN,
        PF_DAEMON_PLIST,
        PF_TOKEN_FILE,
        SUDOERS,
    ]
    .into_iter()
    .chain(ROOTS)
    {
        assert!(h.lstat(p).is_none(), "{p} left");
    }
    assert!(!h.groups.contains("derm-agents"));
    assert_eq!(h.files[CRON_DENY], "# the person's\nbob\n");
    assert_eq!(h.files[AT_DENY], "");
}

#[test]
fn g2a_2_the_last_undo_ends_with_derms_own_program() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = with_the_rest(installed());
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert_eq!(changes(&h), last_undo());
    nothing_left(&h);
}

/// Each thing that is not there is passed over, and the order of the rest
/// is the same.
#[test]
fn g2a_2_the_last_undos_order_holds_with_each_file_absent() {
    let accts = [("derm-max", 601, HOME)];
    let cases: [&[&str]; 11] = [
        &[TAB],
        &[JOB],
        &[CRON_DENY],
        &[AT_DENY],
        &[SSHD_DROPIN],
        &[PF_DAEMON_PLIST],
        &[PF_TOKEN_FILE],
        &[SUDOERS],
        &[HOME],
        &["/private/var/lib/derm", HOME],
        &["/private/var/db/derm", PF_TOKEN_FILE],
    ];
    for absent in cases {
        let mut h = with_the_rest(installed());
        for p in absent {
            let under = format!("{p}/");
            h.stat.retain(|k, _| k != p && !k.starts_with(&under));
            h.files.retain(|k, _| k != p && !k.starts_with(&under));
        }
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{absent:?}: {done:?}");
        let want: Vec<String> = last_undo()
            .into_iter()
            .filter(|s| !absent.iter().any(|p| s.ends_with(&format!(" {p}"))))
            .collect();
        assert_eq!(changes(&h), want, "{absent:?}");
        for p in absent {
            assert!(h.lstat(p).is_none(), "{p} made by the undo");
        }
    }
}

/// With another account left nothing shared goes, the SSH file with it, and
/// derm's own program stays.
#[test]
fn g2a_2_the_undo_of_one_of_two_accounts_keeps_the_ssh_file_and_the_order() {
    let accts = [("derm-max", 601, HOME), ("derm-ada", 602, ADA)];
    let mut h = with_the_rest(installed_two());
    let done = run_uninstall_account(&mut h, &spec_two(&accts), "derm-max", 601);
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert_eq!(
        changes(&h),
        [
            "/bin/launchctl bootout user/601".to_string(),
            "/usr/sbin/sysadminctl -deleteUser derm-max -secure".into(),
            format!("/bin/rm -rf {HOME}"),
            format!("write {PF_ANCHOR_FILE}"),
            format!("/sbin/pfctl -a {PF_ANCHOR} -f {PF_ANCHOR_FILE}"),
            format!("/bin/rm -f {TAB}"),
            format!("/bin/rm -f {JOB}"),
            format!("rewrite {CRON_DENY}"),
            format!("rewrite {AT_DENY}"),
        ]
    );
    for p in SECOND_RUN.into_iter().chain([SSHD_DROPIN, SUDOERS]) {
        assert!(h.lstat(p).is_some(), "{p} gone with one account of two");
    }
}

/// M1-1's rule for the SSH file: it keeps an account that is still there
/// out of SSH, so it stays with the other walls.
#[test]
fn g2a_2_an_account_that_is_still_there_keeps_the_ssh_file() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = with_the_rest(installed());
    h.reply("/usr/sbin/sysadminctl -deleteUser derm-max -secure", 0, "");
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(!done.failures.is_empty(), "{done:?}");
    for p in SECOND_RUN.into_iter().chain([SSHD_DROPIN, SUDOERS, TAB]) {
        assert!(h.lstat(p).is_some(), "{p} gone, the account still there");
    }
    assert!(h.files[CRON_DENY].contains("derm-max"));
    assert!(h.files[AT_DENY].contains("derm-max"));
}

/// macOS with SIP on, as that run met it: once derm's own program is gone,
/// every write derm itself makes is refused. Apple's tools (`/bin/rm`) have
/// paths of their own and go on; a program of derm's that is gone does not
/// start.
pub(crate) struct NamedByPath(pub(crate) Stub);

impl Host for NamedByPath {
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        if argv[0].starts_with(ROOT_LIB) && self.0.lstat(&argv[0]).is_none() {
            return Ran {
                code: -1,
                out: format!("{}: No such file or directory (os error 2)", argv[0]),
            };
        }
        self.0.run(argv, stdin)
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.0.run_as_account(uid, argv, stdin)
    }
    fn lstat(&self, path: &str) -> Option<Stat> {
        self.0.lstat(path)
    }
    fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
        self.0.lstat_checked(path)
    }
    fn read(&self, path: &str) -> Option<String> {
        self.0.read(path)
    }
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
        if self.0.lstat(ROOT_DERM).is_none() {
            return Err(format!(
                "{path}.derm-tmp: Operation not permitted (os error 1)"
            ));
        }
        self.0.write(path, text, mode)
    }
    fn rewrite(&mut self, path: &str, text: &str) -> Result<(), String> {
        if self.0.lstat(ROOT_DERM).is_none() {
            return Err(format!(
                "{path}.derm-tmp: Operation not permitted (os error 1)"
            ));
        }
        self.0.rewrite(path, text)
    }
    fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
        self.0.lock(path)
    }
    fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        self.0.list_dir(path)
    }
}

#[test]
fn g2a_2_on_a_mac_that_names_programs_by_path_the_last_undo_finishes() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = NamedByPath(with_the_rest(installed()));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    nothing_left(&h.0);
}

/// A deny file or the SSH file that cannot change (a lock, or macOS's
/// refusal): it is named, nothing the second run needs is lost, all else
/// goes, and the second run finishes.
#[test]
fn g2a_2_a_file_that_cannot_change_keeps_all_a_second_run_needs() {
    let accts = [("derm-max", 601, HOME)];
    let three = [CRON_DENY, AT_DENY, SSHD_DROPIN];
    for locked in three {
        let mut h = with_the_rest(installed());
        h.refused
            .insert(locked.into(), "Operation not permitted".into());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(
            done.failures.iter().any(|f| f.contains(locked)),
            "{locked}: {done:?}"
        );
        for p in SECOND_RUN {
            assert!(
                h.lstat(p).is_some(),
                "{locked} locked: {p} is gone: {done:?}"
            );
        }
        // The rest of what macOS may refuse went, and what is left is there.
        for other in three.into_iter().filter(|o| *o != locked) {
            match other {
                SSHD_DROPIN => assert!(h.lstat(other).is_none(), "{locked}: {other}"),
                _ => assert!(!h.files[other].contains("derm-max"), "{locked}: {other}"),
            }
        }
        assert!(h.lstat(locked).is_some());
        h.refused.clear();
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{locked}: {done:?}");
        nothing_left(&h);
    }
}

/// derm's own folders: one that cannot go keeps those the second run needs.
#[test]
fn g2a_2_a_folder_that_cannot_go_keeps_the_registry_and_the_program() {
    let accts = [("derm-max", 601, HOME)];
    for (locked, kept) in [
        ("/private/var/lib/derm", &SECOND_RUN[..]),
        ("/private/var/db/derm", &SECOND_RUN[..]),
        ("/private/etc/derm", &SECOND_RUN[..2]),
    ] {
        let mut h = with_the_rest(installed());
        h.refused
            .insert(locked.into(), "Operation not permitted".into());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(done.failures.iter().any(|f| f.contains(locked)));
        for p in kept {
            assert!(h.lstat(p).is_some(), "{locked} locked: {p} is gone");
        }
        h.refused.clear();
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{locked}: {done:?}");
        nothing_left(&h);
    }
}

/// A link at the SSH file's place, a folder or another owner's file is not
/// derm's to remove: named, left as it is, and the undo can run again.
#[test]
fn g2a_2_an_ssh_file_that_is_not_derms_is_named_and_left() {
    let accts = [("derm-max", 601, HOME)];
    for st in [link(), dir(0, 0o755), file(501, 0o644)] {
        let mut h = with_the_rest(installed());
        h.put(SSHD_DROPIN, st);
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(
            done.failures.iter().any(|f| f.contains(SSHD_DROPIN)),
            "{st:?}: {done:?}"
        );
        assert_eq!(h.lstat(SSHD_DROPIN), Some(st));
        for p in SECOND_RUN {
            assert!(h.lstat(p).is_some(), "{st:?}: {p} is gone");
        }
    }
    // One whose folder others can change: not removed either.
    let mut h = with_the_rest(installed());
    h.put("/private/etc/ssh/sshd_config.d", dir(0, 0o777));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done.failures.iter().any(|f| f.contains(SSHD_DROPIN)));
    assert!(h.lstat(SSHD_DROPIN).is_some());
}

/// Only "not found" means a deny file is not there. A link, another owner's
/// file and one that cannot be read may still hold the line: named, left as
/// it is, and the undo can run again.
#[test]
fn g2a_2_a_deny_file_derm_cannot_read_is_not_taken_for_absent() {
    let accts = [("derm-max", 601, HOME)];
    for deny in [CRON_DENY, AT_DENY] {
        for st in [link(), dir(0, 0o755), file(501, 0o644), file(0, 0o644)] {
            let mut h = with_the_rest(installed());
            h.put(deny, st);
            // The real host reads neither a link nor a file macOS keeps.
            h.files.remove(deny);
            let done = run_uninstall(&mut h, &spec(&accts));
            assert!(
                done.failures.iter().any(|f| f.contains(deny)),
                "{deny} {st:?}: {done:?}"
            );
            assert!(
                !h.acts.iter().any(|a| a.ends_with(&format!("write {deny}"))),
                "{deny} {st:?}"
            );
            for p in SECOND_RUN {
                assert!(h.lstat(p).is_some(), "{deny} {st:?}: {p} is gone");
            }
        }
        // An error that is not "not found".
        let mut h = with_the_rest(installed());
        h.denied
            .insert(deny.into(), "Operation not permitted (os error 1)".into());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(done.failures.iter().any(|f| f.contains(deny)), "{done:?}");
        assert!(h.lstat(ROOT_DERM).is_some());
    }
}

/// The install, too: a deny file that is there and cannot be read (macOS
/// refuses it, or it is not text) is never written over with derm's line
/// alone, which would lose the person's.
#[test]
fn g2a_2_an_install_never_writes_over_a_deny_file_it_cannot_read() {
    for deny in [CRON_DENY, AT_DENY] {
        let mut h = Stub::mac();
        h.put(deny, file(0, 0o644));
        let e = write_deny_lines(&mut h, &["derm-max"]).expect_err("refused");
        assert!(e.contains(deny), "{e}");
        assert!(
            !h.acts.iter().any(|a| a.ends_with(&format!("write {deny}"))),
            "{:?}",
            h.acts
        );
    }
}

/// A deny file that is someone else's is not derm's to write, even where root
/// can read it: the undo names it and leaves it, with all that a second run
/// needs, and the install refuses.
#[test]
fn g2a_2_another_owners_deny_file_is_left_as_it_is() {
    let accts = [("derm-max", 601, HOME)];
    for deny in [CRON_DENY, AT_DENY] {
        let theirs = "Guest\nderm-max\n";
        let mut h = with_the_rest(installed());
        h.put(deny, file(501, 0o644));
        h.files.insert(deny.into(), theirs.into());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(
            done.failures.iter().any(|f| f.contains(deny)),
            "{deny}: {done:?}"
        );
        assert_eq!(h.files[deny], theirs, "{deny}");
        for p in SECOND_RUN {
            assert!(h.lstat(p).is_some(), "{deny}: {p} is gone");
        }
        let mut h = Stub::mac();
        h.put(deny, file(501, 0o644));
        h.files.insert(deny.into(), "Guest\n".into());
        let e = write_deny_lines(&mut h, &["derm-max"]).expect_err("refused");
        assert!(e.contains(deny), "{e}");
        assert_eq!(h.files[deny], "Guest\n", "{deny}");
    }
}

/// The install and the undo write the two deny files as the system's own: the
/// mode each was found with stays ([`Host::rewrite`], not [`Host::write`]).
#[test]
fn g2a_2_both_writes_of_a_deny_file_keep_its_mode() {
    let accts = [("derm-max", 601, HOME)];
    for deny in [CRON_DENY, AT_DENY] {
        let mut h = Stub::mac();
        for f in [CRON_DENY, AT_DENY] {
            h.put(f, file(0, 0o600));
            h.files.insert(f.into(), "Guest\n".into());
        }
        write_deny_lines(&mut h, &["derm-max"]).unwrap();
        assert_eq!(h.files[deny], "Guest\nderm-max\n");
        assert_eq!(h.lstat(deny).unwrap().mode, 0o600, "the install: {deny}");
        let mut h = with_the_rest(installed());
        h.put(deny, file(0, 0o600));
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
        assert!(!h.files[deny].contains("derm-max"));
        assert_eq!(h.lstat(deny).unwrap().mode, 0o600, "the undo: {deny}");
    }
}

/// With neither `at.allow` nor `at.deny`, `at` is root's alone
/// (system_cmds-1042.100.6.0.1 `at/perm.c:98-139`). An `at.deny` made for the
/// account would open it to everyone else, and the undo would leave it there:
/// so the install makes none and says so, and the undo leaves none.
#[test]
fn g2a_2_a_mac_without_at_deny_stays_without_it() {
    let mut h = install_host();
    h.files.insert(CRON_DENY.into(), "Guest\n".into());
    let notes = run_install(&mut h, &install_spec(None)).unwrap();
    assert_eq!(h.files[CRON_DENY], "Guest\nderm-max\n");
    assert_eq!(h.files.get(AT_DENY), None);
    assert!(h.lstat(AT_DENY).is_none());
    let named = format!("{CRON_DENY}: derm-max");
    assert!(notes.contains(&named), "no {named:?} in {notes:?}");
    // One that is there gets the line, as on a stock Mac (an empty file).
    let mut h = install_host();
    h.files.insert(AT_DENY.into(), String::new());
    let notes = run_install(&mut h, &install_spec(None)).unwrap();
    assert_eq!(h.files[AT_DENY], "derm-max\n");
    let named = format!("{CRON_DENY}, {AT_DENY}: derm-max");
    assert!(notes.contains(&named), "no {named:?} in {notes:?}");
    // The undo.
    let accts = [("derm-max", 601, HOME)];
    let mut h = with_the_rest(installed());
    h.files.remove(AT_DENY);
    h.stat.remove(AT_DENY);
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert_eq!(h.files.get(AT_DENY), None);
}

/// An undo cut right after it gave back pf's reference: the token file is still
/// there, and `pfctl -X` of a token pf does not hold fails (xnu-12377.121.6
/// `bsd/net/pf_ioctl.c:1669`: `EINVAL`). There is nothing to give back, so the
/// next run finishes. While pf holds it, or may, the failure counts.
#[test]
fn g2a_2_a_cut_after_pfs_reference_went_does_not_stop_the_next_run() {
    let accts = [("derm-max", 601, HOME)];
    let token = spec(&accts).pf_token.unwrap();
    for (held, finishes) in [(vec!["78"], true), (vec!["78", token], false)] {
        let mut h = with_the_rest(installed());
        h.pf_refs = held.iter().map(|t| t.to_string()).collect();
        h.reply(
            &format!("/sbin/pfctl -X {token}"),
            1,
            &format!("{ALTQ}pfctl: Invalid argument\n"),
        );
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures.is_empty(), finishes, "{held:?}: {done:?}");
        assert_eq!(h.lstat(ROOT_DERM).is_none(), finishes, "{held:?}: {done:?}");
    }
    // What pf holds could not be read: it may hold it.
    let mut h = with_the_rest(installed());
    h.reply(&format!("/sbin/pfctl -X {token}"), 1, "pfctl: no\n");
    h.reply("/sbin/pfctl -s References", 1, "pfctl: no\n");
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures.len(), 1, "{done:?}");
    assert!(h.lstat(ROOT_DERM).is_some());
}

/// A run killed while it wrote a deny file leaves its new file beside it. The
/// undo takes it out, whether or not the deny file names the account; one that
/// cannot go is named and stops the undo, and what is not derm's is left.
#[test]
fn g2a_2_the_undo_takes_a_killed_runs_new_file() {
    let accts = [("derm-max", 601, HOME)];
    for deny in [CRON_DENY, AT_DENY] {
        let new = format!("{deny}.derm-tmp");
        let mut h = with_the_rest(installed());
        // Killed before the rename: the file itself has no line.
        h.files.insert(deny.into(), "Guest\n".into());
        h.put(&new, file(0, 0o644));
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
        assert!(h.lstat(&new).is_none(), "{new}");
        // macOS refuses: named, and the next run can finish.
        let mut h = with_the_rest(installed());
        h.put(&new, file(0, 0o644));
        h.refused
            .insert(new.clone(), "Operation not permitted".into());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(done.failures.iter().any(|f| f.contains(&new)), "{done:?}");
        assert!(h.lstat(ROOT_DERM).is_some());
        // `rm` ends with 0 and it is still there: derm looks.
        let mut h = with_the_rest(installed());
        h.put(&new, file(0, 0o644));
        h.reply(&format!("/bin/rm -f {new}"), 0, "");
        let done = run_uninstall(&mut h, &spec(&accts));
        assert!(done.failures.iter().any(|f| f.contains(&new)), "{done:?}");
        // A link of that name: not derm's, so left and said, and no stop.
        let mut h = with_the_rest(installed());
        h.files.insert(deny.into(), "Guest\n".into());
        h.put(&new, link());
        let done = run_uninstall(&mut h, &spec(&accts));
        assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
        assert!(done.notes.iter().any(|n| n.contains(&new)), "{done:?}");
        assert!(h.lstat(&new).is_some());
    }
}

/// A line an undo of the old order left for an account that is gone: the
/// last undo names it with the command that takes it out, and leaves it (the
/// undo takes out only its own accounts' lines, contract C2 (2)).
#[test]
fn g2a_2_a_line_an_older_undo_left_is_named_with_its_command() {
    let accts = [("derm-max", 601, HOME)];
    let old = |h: &mut Stub| {
        h.files
            .insert(CRON_DENY.into(), "Guest\nderm-old\nderm-max\n".into());
    };
    let said = |notes: &[String]| -> Option<String> {
        notes.iter().find(|n| n.contains("derm-old")).cloned()
    };
    let mut h = with_the_rest(installed());
    old(&mut h);
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    let note = said(&done.notes).unwrap_or_else(|| panic!("{done:?}"));
    assert!(
        note.contains("sudo sed -i '' '/^derm-old$/d' /usr/lib/cron/cron.deny"),
        "{note}"
    );
    assert_eq!(h.files[CRON_DENY], "Guest\nderm-old\n");
    // A user of that name is on this Mac: the line is no leftover.
    let mut h = with_the_rest(installed());
    old(&mut h);
    h.users.insert("derm-old".into(), (777, "Someone".into()));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(said(&done.notes), None, "{done:?}");
    // Another account is left: its line is its wall, and nothing is said.
    let two = [("derm-max", 601, HOME), ("derm-old", 602, ADA)];
    let mut h = with_the_rest(installed_two());
    old(&mut h);
    let done = run_uninstall_account(&mut h, &spec_two(&two), "derm-max", 601);
    assert_eq!(said(&done.notes), None, "{done:?}");
}

/// `uninstall.sh` as a real run on a Mac, in a folder of the test's own: a
/// copy whose fixed paths start at that folder, with stand-ins for what reads
/// the system (`uname`, `id`, `stat`, `dscl`, `shasum`, `launchctl`, `pfctl`).
#[cfg(unix)]
struct UndoScript {
    top: std::path::PathBuf,
}

#[cfg(unix)]
impl UndoScript {
    /// No user and no group of derm's, as after an undo's account steps.
    fn new(name: &str) -> Self {
        let top = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("derm-g2a2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let s = UndoScript { top };
        for d in [
            "/usr/local/lib",
            "/usr/lib/cron",
            "/private/etc/ssh/sshd_config.d",
            "/stub",
        ] {
            std::fs::create_dir_all(s.at(d)).unwrap();
        }
        for (tool, body) in [
            ("uname", "echo Darwin"),
            // `id -u` is root; `id -u <name>` finds the users of [`Self::user`].
            (
                "id",
                "[ $# -gt 1 ] || { echo 0; exit; }\n[ -f @TOP@/users/$2 ] && echo 700",
            ),
            ("stat", "echo '0 755'"),
            // The users, their RealName as dscl shows one with a space, and
            // the group when `/group` is there.
            (
                "dscl",
                "case \"$2 $3\" in\n\
                 '-list /Users') echo root; ls @TOP@/users; exit ;;\n\
                 '-read /Users/'*) n=${3##*/}; [ -f @TOP@/users/$n ] && case $4 in\n\
                 RealName) echo RealName:; echo \" $(cat @TOP@/users/$n)\"; exit ;;\n\
                 *) echo \"$4: $(cat @TOP@/homes/$n 2>/dev/null || echo /Users/$n)\"; exit ;; esac ;;\n\
                 '-read /Groups/'*) [ -f @TOP@/group ] && { echo 'PrimaryGroupID: 601'; exit; } ;;\n\
                 esac\n\
                 echo '<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)' >&2\nexit 56",
            ),
            ("shasum", "echo sums"),
            // derm's job and its pf rules, while these files are there.
            (
                "launchctl",
                "[ -f @TOP@/loaded ] && exit\n\
                 echo 'Could not find service \"x\" in domain for system' >&2\nexit 113",
            ),
            ("pfctl", "cat @TOP@/pf-rules 2>/dev/null; echo 'No ALTQ support in kernel' >&2"),
        ] {
            let body = body.replace("@TOP@", &s.top.display().to_string());
            s.program(&format!("/stub/{tool}"), &body);
        }
        std::fs::create_dir_all(s.at("/users")).unwrap();
        s
    }
    /// A user of this Mac with that RealName.
    fn user(&self, name: &str, real: &str) {
        self.put(&format!("/users/{name}"), real);
    }
    /// The sudoers rule an install writes for `who`, any name at all, with the
    /// helper by the path the copy of the script has.
    fn rule(&self, who: &str) -> String {
        let (_, text) = sudoers_rule("tony").unwrap();
        text.replace("tony", who)
            .replace("/usr/local/", &format!("{}/", self.shown("/usr/local")))
    }
    /// Everything an undo cleans, but the account and its group.
    fn all_but_the_account(&self) {
        self.leftovers();
        self.put("/usr/lib/cron/tabs/derm-max", "* * * * * x\n");
        self.put("/loaded", "");
        self.put(PF_DAEMON_PLIST, "<plist/>\n");
        self.put("/pf-rules", "block return out quick\n");
        self.put("/private/etc/sudoers.d/derm-tony", &self.rule("tony"));
        self.put("/private/var/lib/derm/agents/max/x", "");
    }
    fn at(&self, p: &str) -> std::path::PathBuf {
        self.top.join(p.trim_start_matches('/'))
    }
    /// `p` as the script prints it.
    fn shown(&self, p: &str) -> String {
        self.at(p).display().to_string()
    }
    fn put(&self, p: &str, text: &str) {
        std::fs::create_dir_all(self.at(p).parent().unwrap()).unwrap();
        std::fs::write(self.at(p), text).unwrap();
    }
    /// Written by a child (rules case 154). While another test's fork holds a
    /// stand-in open for writing it cannot be started, and `sh` then goes on
    /// to the next folder of `PATH` without a word: this machine's `uname`.
    fn program(&self, p: &str, body: &str) {
        let file = self.at(p);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        crate::test_exec::write_exec(&file, format!("#!/bin/sh\n{body}\n").as_bytes(), 0o755);
    }
    /// What an install leaves, with `undo` for derm's root copy's part.
    fn install(&self, undo: &str) {
        self.program(ROOT_DERM, undo);
        self.program("/usr/local/lib/derm/bin/derm-macos-account", "exit 0");
        self.put("/usr/local/lib/derm/agent-user/uninstall.sh", "the undo\n");
        self.put("/private/etc/derm/install.sha256", "sums\n");
        self.put("/private/etc/derm/agents.json", "{}\n");
        self.leftovers();
    }
    /// What the undo of the old order left once derm's program was gone.
    fn leftovers(&self) {
        self.put(CRON_DENY, "Guest\nderm-max\n");
        self.put(AT_DENY, "derm-max\n");
        self.put(SSHD_DROPIN, "DenyGroups derm-agents\n");
    }
    /// The exit code, and what it printed (stdout, then stderr).
    fn run(&self) -> (Option<i32>, String) {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packaging/macos/agent-user/uninstall.sh"),
        )
        .unwrap()
        .replace("PATH=/usr/bin:", "PATH=@TOP@/stub:/usr/bin:")
        .replace("=/usr/local/lib/derm", "=@TOP@/usr/local/lib/derm")
        .replace("=/usr/lib/cron", "=@TOP@/usr/lib/cron")
        .replace("=/private/", "=@TOP@/private/")
        .replace("=/Library/", "=@TOP@/Library/")
        .replace("/usr/bin/shasum", "@TOP@/stub/shasum")
        .replace("@TOP@", &self.top.display().to_string());
        self.put("/run/uninstall.sh", &text);
        let out = std::process::Command::new("/bin/sh")
            .arg(self.at("/run/uninstall.sh"))
            .args(["--account", "max", "--yes"])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.shown("/stub")))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }
    /// The commands it printed, in order, `sudo` and the test's folder left out.
    fn commands(&self, said: &str) -> Vec<String> {
        said.lines()
            .filter_map(|l| l.trim().strip_prefix("sudo "))
            .map(|l| l.replace(&self.top.display().to_string(), ""))
            .collect()
    }
    /// The way out: each thing left, with the command that removes it.
    fn way_out(&self, said: &str) {
        for (file, command) in [
            (CRON_DENY, "sudo sed -i '' '/^derm-max$/d' "),
            (AT_DENY, "sudo sed -i '' '/^derm-max$/d' "),
            (SSHD_DROPIN, "sudo rm "),
        ] {
            let line = format!("{command}{}", self.shown(file));
            assert!(
                said.lines().any(|l| l.trim() == line),
                "no line {line:?} in:\n{said}"
            );
        }
    }
}

#[cfg(unix)]
impl Drop for UndoScript {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
    }
}

/// An undo that stops with its root copy still there names the exact command
/// that runs it again.
#[cfg(unix)]
#[test]
fn g2a_2_a_stopped_undo_prints_the_command_that_finishes_it() {
    let s = UndoScript::new("stopped");
    s.install("echo 'derm agents: at.deny: refused' >&2\nexit 1");
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    let again = format!(
        "sudo {} --account max",
        s.shown("/usr/local/lib/derm/agent-user/uninstall.sh")
    );
    assert!(said.contains(&again), "no {again:?} in:\n{said}");
    assert!(s.at(SSHD_DROPIN).exists(), "{said}");
}

/// A Mac an older derm's undo left: its root copy and registry gone, the
/// deny lines and the SSH file still there. The undo, run from derm's
/// package, changes nothing and prints what is left and how each goes.
#[cfg(unix)]
#[test]
fn g2a_2_a_mac_an_older_undo_left_gets_a_way_out() {
    let s = UndoScript::new("older");
    s.leftovers();
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    s.way_out(&said);
    // It only prints.
    let read = |p: &str| std::fs::read_to_string(s.at(p)).unwrap();
    assert_eq!(read(CRON_DENY), "Guest\nderm-max\n");
    assert_eq!(read(AT_DENY), "derm-max\n");
    assert!(s.at(SSHD_DROPIN).exists());
    // One of them left: that one, and nothing that is not there.
    s.put(CRON_DENY, "Guest\n");
    std::fs::remove_file(s.at(AT_DENY)).unwrap();
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains(&format!("sudo rm {}", s.shown(SSHD_DROPIN))));
    assert!(!said.contains("sudo sed"), "{said}");
    // Nothing left: said so.
    std::fs::remove_file(s.at(SSHD_DROPIN)).unwrap();
    let (code, said) = s.run();
    assert_eq!(code, Some(0), "{said}");
    assert!(!said.contains("sudo "), "{said}");
}

/// The same way out when it is this run that ends like that: a root copy of
/// an older derm that removes its own folders and is then refused.
#[cfg(unix)]
#[test]
fn g2a_2_an_undo_whose_root_copy_is_gone_prints_the_way_out() {
    let s = UndoScript::new("gone");
    s.install(&format!(
        "/bin/rm -rf {} {}\necho 'derm agents: cron.deny: Operation not permitted' >&2\nexit 1",
        s.shown("/usr/local/lib/derm"),
        s.shown("/private/etc/derm")
    ));
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    s.way_out(&said);
    assert!(
        !said.contains("uninstall.sh --account max"),
        "names a program that is gone:\n{said}"
    );
}

/// An undo killed between its last two folders leaves derm's program and the
/// undo without the registry and the sums: run again, it changes nothing and
/// prints the one command left.
#[cfg(unix)]
#[test]
fn g2a_2_derms_own_folder_alone_gets_its_command() {
    let s = UndoScript::new("alone");
    s.program(ROOT_DERM, "echo ran >&2\nexit 1");
    s.put("/usr/local/lib/derm/agent-user/uninstall.sh", "the undo\n");
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    let line = format!("sudo rm -fr {}", s.shown("/usr/local/lib/derm"));
    let commands: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("sudo "))
        .collect();
    assert_eq!(commands, [line.as_str()], "{said}");
    assert!(s.at(ROOT_DERM).exists());
}

/// While the group is there an account may be, and its walls with it: no
/// command takes one away, and derm's root copy has to come back first.
#[cfg(unix)]
#[test]
fn g2a_2_the_way_out_takes_no_wall_from_an_account_that_may_be_there() {
    let s = UndoScript::new("group");
    s.leftovers();
    s.put("/group", "");
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("derm-agents") && said.contains("install.sh"),
        "{said}"
    );
    assert!(!said.contains("sudo sed") && !said.contains("sudo rm"));
}

/// Where derm's undo cleans, and what each thing left there alone gets when it
/// is surely derm's: the one command that removes it, and no exit 0. With
/// nothing left it says so.
#[cfg(unix)]
#[test]
fn g2a_2_each_thing_left_alone_is_named_with_its_command() {
    use super::super::PF_DAEMON_LABEL;
    let s = UndoScript::new("each");
    let (code, said) = s.run();
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("Nothing of derm's"), "{said}");
    assert_eq!(s.commands(&said), Vec::<String>::new(), "{said}");
    let rule = s.rule("tony");
    let sed = |f: &str| format!("sed -i '' '/^derm-max$/d' {f}");
    let rm = |f: &str| format!("rm {f}");
    let new_cron = format!("{CRON_DENY}.derm-tmp");
    let new_at = format!("{AT_DENY}.derm-tmp");
    let sudoers = "/private/etc/sudoers.d/derm-tony";
    for (left, text, command) in [
        (CRON_DENY, "Guest\nderm-max\n", sed(CRON_DENY)),
        (AT_DENY, "derm-max\n", sed(AT_DENY)),
        (&*new_cron, "Guest\n", rm(&new_cron)),
        (&*new_at, "", rm(&new_at)),
        (SSHD_DROPIN, "DenyGroups derm-agents\n", rm(SSHD_DROPIN)),
        (
            "/loaded",
            "",
            format!("launchctl bootout system/{PF_DAEMON_LABEL}"),
        ),
        (PF_DAEMON_PLIST, "<plist/>\n", rm(PF_DAEMON_PLIST)),
        (
            "/pf-rules",
            "block return out quick\n",
            format!("pfctl -a {PF_ANCHOR} -F all"),
        ),
        (sudoers, &*rule, rm(sudoers)),
        (
            "/private/var/lib/derm/agents/max/x",
            "",
            "rm -fr /private/var/lib/derm".into(),
        ),
        (PF_TOKEN_FILE, "", "rm -fr /private/var/db/derm".into()),
        (
            "/private/etc/derm/agents.json",
            "{}\n",
            "rm -fr /private/etc/derm".into(),
        ),
        (
            "/usr/local/lib/derm/bin/x",
            "",
            "rm -fr /usr/local/lib/derm".into(),
        ),
    ] {
        let s = UndoScript::new("each");
        s.put(left, text);
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{left}: {said}");
        assert_eq!(s.commands(&said), [command], "{left}: {said}");
        assert!(!said.contains("Nothing of derm's"), "{left}: {said}");
        assert!(s.at(left).exists(), "{left}: it only prints");
    }
}

/// An account that is still a user of this Mac, its group gone: it is named
/// with the command that deletes it, and none of its walls gets one.
#[cfg(unix)]
#[test]
fn g2a_2_an_account_without_its_group_goes_before_its_walls() {
    let s = UndoScript::new("user");
    s.leftovers();
    s.user("derm-max", "derm agent max");
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(
        s.commands(&said),
        ["sysadminctl -deleteUser derm-max -secure"],
        "{said}"
    );
    // Any account of derm's, not only the one that was asked for.
    let s = UndoScript::new("user");
    s.leftovers();
    s.user("derm-pro", "derm agent pro");
    let (_, said) = s.run();
    assert_eq!(
        s.commands(&said),
        ["sysadminctl -deleteUser derm-pro -secure"],
        "{said}"
    );
}

/// A sudoers file gets a command only when it is derm's own: its name a
/// person's plain login name, its whole text the rule the install writes for
/// that person. An admin's file that also names the helper would go whole, and
/// a name is only printed in a command when no shell reads more in it.
#[cfg(unix)]
#[test]
fn g2a_2_only_derms_own_sudoers_rule_gets_a_command() {
    let dir = "/private/etc/sudoers.d/derm-";
    let long = "a".repeat(33);
    for (name, more, ours) in [
        ("tony", "", true),
        (&long[1..], "", true),
        // An admin's own line in the same file, before or after.
        ("tony", "tony ALL=(ALL) ALL\n", false),
        ("tony", "# mine\n", false),
        // A name no install writes, whatever its text says.
        ("x;reboot", "", false),
        ("x\n   sudo reboot", "", false),
        ("Tony", "", false),
        ("root", "", false),
        ("-tony", "", false),
        (&long[..], "", false),
        ("tony.derm-new", "", false),
    ] {
        let s = UndoScript::new("sudoers");
        let f = format!("{dir}{name}");
        s.put(&f, &format!("{}{more}", s.rule(name)));
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{name:?}: {said}");
        let want: Vec<String> = ours.then(|| format!("rm {f}")).into_iter().collect();
        assert_eq!(s.commands(&said), want, "{name:?}: {said}");
        assert!(said.contains("/private/etc/sudoers.d/derm-"), "{said}");
    }
    // Another person's rule under this name, and a link to derm's own.
    let s = UndoScript::new("sudoers");
    s.put(&format!("{dir}tony"), &s.rule("ann"));
    s.put("/kept", &s.rule("bob"));
    std::os::unix::fs::symlink(s.at("/kept"), s.at(&format!("{dir}bob"))).unwrap();
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(s.commands(&said), Vec::<String>::new(), "{said}");
    for who in ["tony", "bob"] {
        assert!(said.contains(&format!("{dir}{who}")), "{who}: {said}");
    }
}

/// A tool that could not be asked did not say "nothing": it is named, and there
/// is no exit 0. launchd's and pf's own words for a thing that is not there are
/// an answer, whatever `pfctl` exits with then (xnu-12377.121.6
/// `bsd/net/pf_ioctl.c:2964`: `EINVAL`).
#[cfg(unix)]
#[test]
fn g2a_2_a_tool_that_could_not_be_asked_is_not_nothing() {
    let altq = "echo 'No ALTQ support in kernel' >&2\necho 'ALTQ related functions disabled' >&2\n";
    let gone = "echo 'pfctl: DIOCGETRULES: Invalid argument' >&2\n";
    for (tool, body, says) in [
        ("launchctl", "echo 'Operation not permitted' >&2\nexit 1", "launchctl could not be asked"),
        ("launchctl", "exit 5", "launchctl could not be asked"),
        ("pfctl", "echo 'pfctl: /dev/pf: Permission denied' >&2\nexit 1", "pfctl could not be asked"),
        ("pfctl", "echo 'pfctl: DIOCGETRULES: Operation not permitted' >&2", "pfctl could not be asked"),
        ("pfctl", "exit 1", "pfctl could not be asked"),
        (
            "cat",
            "case \"$1\" in */sudoers.d/*) echo 'cat: refused' >&2; exit 1 ;; esac\nexec /bin/cat \"$@\"",
            "/private/etc/sudoers.d/derm-tony could not be read",
        ),
        (
            "ls",
            "case \"$*\" in */sudoers.d*) echo 'ls: refused' >&2; exit 1 ;; esac\nexec /bin/ls \"$@\"",
            "/private/etc/sudoers.d could not be read",
        ),
    ] {
        let s = UndoScript::new("asked");
        if tool == "cat" {
            s.put("/private/etc/sudoers.d/derm-tony", &s.rule("tony"));
        } else {
            s.put("/private/etc/sudoers.d/other", "x\n");
        }
        s.program(&format!("/stub/{tool}"), &format!("{altq}{body}"));
        let (code, said) = s.run();
        let shown = said.replace(&s.shown("")[..], "/");
        assert_eq!(code, Some(1), "{body}: {said}");
        assert!(shown.contains(says), "{body}: no {says:?} in {shown}");
        assert_eq!(s.commands(&said), Vec::<String>::new(), "{body}: {said}");
        assert!(!said.contains("Nothing of derm's"), "{body}: {said}");
    }
    for exit in ["exit 0", "exit 1"] {
        let s = UndoScript::new("asked");
        s.program("/stub/pfctl", &format!("{altq}{gone}{exit}"));
        let (code, said) = s.run();
        assert_eq!(code, Some(0), "{exit}: {said}");
    }
}

/// While a user may be an agent account, no command takes a wall: derm's mark
/// changed on the account that was asked for, on another one that still has an
/// agent's home, or the name answered by a directory server alone.
#[cfg(unix)]
#[test]
fn g2a_2_a_user_that_may_be_an_account_keeps_every_wall() {
    type Case = (&'static str, fn(&UndoScript));
    let cases: [Case; 3] = [
        ("derm-max is a user", |s| s.user("derm-max", "Max")),
        ("derm-pro may be an agent account", |s| {
            s.user("derm-pro", "Pro");
            s.put(
                "/homes/derm-pro",
                &s.shown("/private/var/lib/derm/agents/pro"),
            );
        }),
        ("derm-max is a user", |s| {
            s.program("/stub/id", "[ $# -gt 1 ] || echo 0")
        }),
    ];
    for (says, make) in cases {
        let s = UndoScript::new("may-be");
        s.all_but_the_account();
        make(&s);
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{says}: {said}");
        assert!(said.contains(says), "{says}: {said}");
        assert_eq!(s.commands(&said), Vec::<String>::new(), "{says}: {said}");
    }
}

/// A name that is no user here may be one of a directory server that does not
/// answer. Its crontab is named to look at first, with no command, and so is a
/// deny line of any name but the one that was asked for.
#[cfg(unix)]
#[test]
fn g2a_2_a_name_nobody_answers_for_is_not_called_gone() {
    for name in ["derm-smith", "derm-max"] {
        let s = UndoScript::new("unknown");
        s.put(&format!("/usr/lib/cron/tabs/{name}"), "* * * * * x\n");
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{said}");
        assert_eq!(s.commands(&said), Vec::<String>::new(), "{said}");
        assert!(
            said.contains(&format!("/usr/lib/cron/tabs/{name}")) && said.contains("Look at it"),
            "{said}"
        );
    }
    let s = UndoScript::new("unknown");
    s.put(CRON_DENY, "derm-smith\nderm-max\n");
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(
        s.commands(&said),
        [format!("sed -i '' '/^derm-max$/d' {CRON_DENY}")],
        "{said}"
    );
    assert!(said.contains("--account smith"), "{said}");
}

/// What only looks like derm's: a user of such a name without derm's mark, its
/// crontab, and another program's sudo rule. Nothing gets a command, and a
/// deny line of that living user's is named and left, since it may be a wall.
#[cfg(unix)]
#[test]
fn g2a_2_what_is_not_derms_gets_no_command() {
    let s = UndoScript::new("not-derms");
    // A name that ends as the mark does, and one of another agent's slug.
    s.user("derm-own", "Not a derm agent own");
    s.user("derm-too", "derm agent own");
    s.put("/usr/lib/cron/tabs/derm-own", "* * * * * x\n");
    s.put(CRON_DENY, "Guest\nderm\nderm-max \n# derm-max\n");
    s.put(
        "/private/etc/sudoers.d/derm-runner",
        "derm-runner ALL=(root) NOPASSWD: /usr/local/lib/derm-auto/steps/undo\n",
    );
    let (code, said) = s.run();
    assert_eq!(s.commands(&said), Vec::<String>::new(), "{said}");
    assert_eq!(code, Some(0), "{said}");
    s.put(AT_DENY, "derm-own\n");
    let (code, said) = s.run();
    assert_eq!(s.commands(&said), Vec::<String>::new(), "{said}");
    assert_eq!(code, Some(1), "{said}");
    let living = "names derm-own, a user of this Mac";
    assert!(said.contains(living), "{said}");
    // A user is one that either source knows: `id` alone (a directory
    // server's), or the list alone (`id` did not answer).
    for (listed, id) in [
        (
            false,
            "[ $# -gt 1 ] || { echo 0; exit; }\n[ $2 = derm-own ] && echo 900",
        ),
        (true, "[ $# -gt 1 ] || { echo 0; exit; }\nexit 1"),
    ] {
        let s = UndoScript::new("not-derms");
        s.program("/stub/id", id);
        if listed {
            s.user("derm-own", "Someone");
        }
        s.put("/usr/lib/cron/tabs/derm-own", "* * * * * x\n");
        s.put(CRON_DENY, "derm-own\n");
        let (code, said) = s.run();
        assert_eq!(s.commands(&said), Vec::<String>::new(), "{listed}: {said}");
        assert_eq!(code, Some(1), "{listed}: {said}");
        // Neither its line nor its crontab is said to be nobody's.
        assert!(said.contains(living), "{listed}: {said}");
        assert!(!said.contains("/cron/tabs/"), "{listed}: {said}");
    }
}

/// A place that cannot be read may hold something of derm's: it is named, and
/// the undo neither says that nothing is left nor ends with 0.
#[cfg(unix)]
#[test]
fn g2a_2_what_cannot_be_read_is_named_and_is_not_nothing() {
    use std::os::unix::fs::symlink;
    type Case = (&'static str, fn(&UndoScript));
    let refuse = |s: &UndoScript, tool: &str, what: &str| {
        s.program(
            &format!("/stub/{tool}"),
            &format!(
                "case \"$*\" in *{what}*) echo '{tool}: Operation not permitted' >&2; exit 1 ;; esac\n\
                 exec /bin/{tool} \"$@\""
            ),
        );
    };
    let cases: [Case; 6] = [
        ("cron.deny is a link or a folder", |s| {
            symlink("/nowhere", s.at(CRON_DENY)).unwrap()
        }),
        ("cron.deny is a link or a folder", |s| {
            s.put("/usr/lib/cron/elsewhere", "Guest\n");
            symlink(s.at("/usr/lib/cron/elsewhere"), s.at(CRON_DENY)).unwrap()
        }),
        ("at.deny is a link or a folder", |s| {
            std::fs::create_dir(s.at(AT_DENY)).unwrap()
        }),
        // A list with nobody in it is no list: every Mac has users.
        ("The users of this Mac could not be read", |s| {
            s.program(
                "/stub/dscl",
                "case \"$2\" in -list) exit ;; esac\n\
                 echo '<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)' >&2\nexit 56",
            )
        }),
        ("The users of this Mac could not be read", |s| {
            s.program(
                "/stub/dscl",
                "case \"$2\" in -list) exit 1 ;; esac\n\
                 echo '<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)' >&2\nexit 56",
            )
        }),
        ("derm-max may be an agent account", |s| {
            s.program(
                "/stub/dscl",
                "case \"$2\" in -list) echo derm-max; exit ;; esac\n\
                 case \"$3\" in /Users/*) echo 'DS Error: -14120' >&2; exit 120 ;; esac\n\
                 echo '<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)' >&2\nexit 56",
            )
        }),
    ];
    for (says, make) in cases {
        let s = UndoScript::new("unread");
        make(&s);
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{says}: {said}");
        assert!(said.contains(says), "{says}: {said}");
        assert_eq!(s.commands(&said), Vec::<String>::new(), "{says}: {said}");
        assert!(!said.contains("Nothing of derm's"), "{says}: {said}");
    }
    // By macOS's refusal, as without Full Disk Access.
    for (tool, what, says) in [
        ("ls", "/cron/tabs", "tabs could not be read"),
        ("cat", "/cron.deny", "cron.deny could not be read"),
    ] {
        let s = UndoScript::new("unread");
        std::fs::create_dir(s.at("/usr/lib/cron/tabs")).unwrap();
        s.put(CRON_DENY, "Guest\n");
        refuse(&s, tool, what);
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{says}: {said}");
        assert!(said.contains(says), "{says}: {said}");
        assert!(!said.contains("Nothing of derm's"), "{says}: {said}");
    }
}

/// The undo runs only with derm's root copy, its own copy and their sums there;
/// without one of them derm's program is not started, and the way out is
/// printed. After a stop, the command to run again is printed only while those
/// three and the registry are there.
#[cfg(unix)]
#[test]
fn g2a_2_an_undo_that_cannot_run_is_not_started_or_named() {
    let undo = "/usr/local/lib/derm/agent-user/uninstall.sh";
    let needs = [ROOT_DERM, undo, "/private/etc/derm/install.sha256"];
    for gone in needs {
        let s = UndoScript::new("cannot");
        s.install(&format!("echo ran >'{}'", s.shown("/ran")));
        std::fs::remove_file(s.at(gone)).unwrap();
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{gone}: {said}");
        assert!(!s.at("/ran").exists(), "{gone}: {said}");
        s.way_out(&said);
    }
    for gone in needs.into_iter().chain(["/private/etc/derm/agents.json"]) {
        let s = UndoScript::new("cannot");
        s.install(&format!("rm -f '{}'\nexit 1", s.shown(gone)));
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{gone}: {said}");
        assert!(
            !said.contains("this finishes"),
            "{gone} is gone, so it does not:\n{said}"
        );
        s.way_out(&said);
    }
}

/// Before it changes anything the undo checks what it would run as root: each
/// copy a plain file, and their sums the ones the install wrote.
#[cfg(unix)]
#[test]
fn g2a_2_copies_that_are_not_the_installs_run_nothing() {
    let helper = "/usr/local/lib/derm/bin/derm-macos-account";
    let undo = "/usr/local/lib/derm/agent-user/uninstall.sh";
    let sums = "/private/etc/derm/install.sha256";
    type Make = Box<dyn Fn(&UndoScript)>;
    let mut cases: Vec<(String, Make)> = vec![(
        "sums that differ".into(),
        Box::new(move |s| s.put(sums, "other sums\n")),
    )];
    for f in [ROOT_DERM, helper, undo, sums] {
        cases.push((
            format!("{f} a link"),
            Box::new(move |s| {
                std::fs::rename(s.at(f), s.at("/moved")).unwrap();
                std::os::unix::fs::symlink(s.at("/moved"), s.at(f)).unwrap();
            }),
        ));
    }
    for (what, answer) in [
        ("another owner's folder", "501 755"),
        ("open to a group", "0 775"),
        ("open to all", "0 757"),
    ] {
        cases.push((
            what.into(),
            Box::new(move |s| s.program("/stub/stat", &format!("echo '{answer}'"))),
        ));
    }
    cases.push((
        "not root".into(),
        Box::new(|s| s.program("/stub/id", "echo 501")),
    ));
    cases.push((
        "a folder that is a link".into(),
        Box::new(|s| {
            std::fs::rename(s.at("/usr/local/lib/derm"), s.at("/moved")).unwrap();
            std::os::unix::fs::symlink(s.at("/moved"), s.at("/usr/local/lib/derm")).unwrap();
        }),
    ));
    for (what, make) in cases {
        let s = UndoScript::new("copies");
        s.install(&format!("echo ran >'{}'", s.shown("/ran")));
        make(&s);
        let (code, said) = s.run();
        assert_eq!(code, Some(1), "{what}: {said}");
        assert!(!s.at("/ran").exists(), "{what}: {said}");
        assert!(s.at(SSHD_DROPIN).exists(), "{what}: {said}");
    }
}

/// After derm's root copy: the SSH file an older one left goes with the last
/// account, stays while another is there, and a link in its place is refused.
#[cfg(unix)]
#[test]
fn g2a_2_an_ssh_file_an_older_root_copy_left_goes_with_the_last_account() {
    let last = |s: &UndoScript| {
        format!(
            "rm -rf '{}' '{}'",
            s.shown("/private/etc/derm"),
            s.shown("/usr/local/lib/derm")
        )
    };
    let s = UndoScript::new("ssh");
    s.install(&last(&s));
    let (code, said) = s.run();
    assert_eq!(code, Some(0), "{said}");
    assert!(!s.at(SSHD_DROPIN).exists(), "{said}");
    // Another account is left: its wall stays.
    let s = UndoScript::new("ssh");
    s.install("exit 0");
    let (code, said) = s.run();
    assert_eq!(code, Some(0), "{said}");
    assert!(s.at(SSHD_DROPIN).exists(), "{said}");
    // A link is not followed and not removed.
    let s = UndoScript::new("ssh");
    s.install(&last(&s));
    s.put("/kept", "x\n");
    std::fs::remove_file(s.at(SSHD_DROPIN)).unwrap();
    std::os::unix::fs::symlink(s.at("/kept"), s.at(SSHD_DROPIN)).unwrap();
    let (code, said) = s.run();
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("is a link: not removed"), "{said}");
    assert!(s.at("/kept").exists() && s.at(SSHD_DROPIN).is_symlink());
}

/// As the installer (item 4 review L4, R2-L2): macOS's sudo keeps the
/// person's `PATH` (rules case 380), so the undo, as root, runs nothing from
/// it. None of the programs planted first on `PATH` runs, and the run ends at
/// the system check.
#[cfg(unix)]
#[test]
fn g2a_2_the_undo_runs_nothing_from_the_persons_path() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if cfg!(target_os = "macos") && unsafe { libc::geteuid() } == 0 {
        return; // as root on macOS this would be a real undo
    }
    let s = UndoScript::new("path");
    let ran = s.shown("/ran");
    for (tool, says) in [
        ("uname", "Darwin"),
        ("id", "0"),
        ("stat", "0 755"),
        ("dscl", ""),
        ("cat", ""),
        ("grep", ""),
        ("sed", ""),
        ("sort", ""),
    ] {
        s.program(
            &format!("/planted/{tool}"),
            &format!("echo {tool} >>'{ran}'\necho {says}"),
        );
    }
    let out = std::process::Command::new("/bin/sh")
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packaging/macos/agent-user/uninstall.sh"),
        )
        .args(["--account", "max", "--yes"])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", s.shown("/planted")))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let planted = std::fs::read_to_string(&ran).unwrap_or_default();
    assert_eq!(planted, "", "a planted program ran: {planted}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("this uninstaller is for macOS") || err.contains("run as root"),
        "{err}"
    );
}
