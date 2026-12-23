//! The text of a chat's profile (contract C7). Lane B1, part 2. The doc is
//! on [`super::chat_profile`].

use std::fmt::Write as _;

/// srt 0.0.81's Mach services (`macos-sandbox-utils.js:769-786`).
const MACH: [&str; 16] = [
    "com.apple.audio.systemsoundserver",
    "com.apple.distributed_notifications@Uv3",
    "com.apple.FontObjectsServer",
    "com.apple.fonts",
    "com.apple.logd",
    "com.apple.lsd.mapdb",
    "com.apple.PowerManagement.control",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.bsd.dirhelper",
    "com.apple.securityd.xpc",
    "com.apple.coreservices.launchservicesd",
    "com.apple.SecurityServer",
    "com.apple.trustd.agent",
];

/// srt 0.0.81's sysctl names and prefixes (`:838-890`); never
/// `kern.procargs2`.
const SYSCTL: [&str; 49] = [
    "hw.activecpu",
    "hw.busfrequency_compat",
    "hw.byteorder",
    "hw.cacheconfig",
    "hw.cachelinesize_compat",
    "hw.cpufamily",
    "hw.cpufrequency",
    "hw.cpufrequency_compat",
    "hw.cputype",
    "hw.l1dcachesize_compat",
    "hw.l1icachesize_compat",
    "hw.l2cachesize_compat",
    "hw.l3cachesize_compat",
    "hw.logicalcpu",
    "hw.logicalcpu_max",
    "hw.machine",
    "hw.memsize",
    "hw.ncpu",
    "hw.nperflevels",
    "hw.packages",
    "hw.pagesize_compat",
    "hw.pagesize",
    "hw.physicalcpu",
    "hw.physicalcpu_max",
    "hw.tbfrequency_compat",
    "hw.vectorunit",
    "kern.argmax",
    "kern.bootargs",
    "kern.hostname",
    "kern.maxfiles",
    "kern.maxfilesperproc",
    "kern.maxproc",
    "kern.ngroups",
    "kern.osproductversion",
    "kern.osrelease",
    "kern.ostype",
    "kern.osvariant_status",
    "kern.osversion",
    "kern.secure_kernel",
    "kern.tcsm_available",
    "kern.tcsm_enable",
    "kern.usrstack64",
    "kern.version",
    "kern.willshutdown",
    "machdep.cpu.brand_string",
    "machdep.ptrauth_enabled",
    "security.mac.lockdown_mode_state",
    "sysctl.proc_cputype",
    "vm.loadavg",
];
const SYSCTL_PREFIX: [&str; 9] = [
    "hw.optional.arm",
    "hw.optional.arm.",
    "hw.optional.armv8_",
    "hw.perflevel",
    "kern.proc.all",
    "kern.proc.pgrp.",
    "kern.proc.pid.",
    "machdep.cpu.",
    "net.routetable.",
];

/// An absolute path with no `.`, `..` or empty part and nothing SBPL's
/// string or a log line would take apart (no `"`, `\`, NUL, newline).
fn plain_abs(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && !p.ends_with('/')
        && !p.contains(['"', '\\', '\0', '\n', '\r'])
        && p[1..]
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

fn inside_or_at(child: &str, parent: &str) -> bool {
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|r| r.starts_with('/'))
}

/// A path as an SBPL string (srt's `escapePath`: a JSON string; the paths
/// are plain, so this is the path in quotes).
fn q(p: &str) -> String {
    format!("\"{p}\"")
}

pub(super) fn chat_profile(spec: &super::ProfileSpec<'_>) -> Result<String, String> {
    let refuse = |why: String| Err(format!("derm run: the chat's profile is refused: {why}"));
    if spec.chat.is_empty()
        || spec.chat.len() > 64
        || !spec
            .chat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return refuse(format!("the chat id {:?}", spec.chat));
    }
    for (what, p) in [
        ("store", spec.store),
        ("store reader", spec.store_reader),
        ("account home", spec.account_home),
    ] {
        if !plain_abs(p) {
            return refuse(format!("its {what} {p:?} is not a plain absolute path"));
        }
    }
    for p in spec.write_roots.iter().chain(spec.deny_read) {
        if !plain_abs(p) {
            return refuse(format!("{p:?} is not a plain absolute path"));
        }
    }
    let home = spec.account_home;
    if !inside_or_at(spec.store, home) || spec.store == home {
        return refuse(format!("the store {} is not inside {home}", spec.store));
    }
    let library = format!("{home}/Library");
    for w in spec.write_roots {
        if inside_or_at(home, w) || inside_or_at(w, &library) {
            return refuse(format!(
                "the write root {w} would open the account home or its Library"
            ));
        }
    }
    if let Some(b) = spec.bridge {
        let base = super::MAC_BRIDGES;
        let uid_dir = b.rsplit_once('/').map(|(a, _)| a).unwrap_or_default();
        if !plain_abs(b) || uid_dir.rsplit_once('/').map(|(a, _)| a) != Some(base) {
            return refuse(format!(
                "the bridge folder {b:?} is not {base}/<uid>/<name>"
            ));
        }
    }
    if spec.loopback_ports.contains(&0) {
        return refuse("port 0".into());
    }
    let mut t = String::new();
    let mut line = |s: &str| {
        t.push_str(s);
        t.push('\n');
    };
    line("(version 1)");
    line(&format!(
        "(deny default (with message \"derm-{}\"))",
        spec.chat
    ));
    line("");
    // G2b decisions 39 and 49 (design `g2b_settings_port_design.md` 2.8):
    // no task port, not even inside this sandbox; the four denies come
    // after every allow, below ([`TASK_PORT_DENIES`]).
    line("; Processes: info and signals inside this sandbox only; no task port");
    line("(allow process-exec)");
    line("(allow process-fork)");
    line("(allow process-info* (target same-sandbox))");
    line("(allow signal (target same-sandbox))");
    line("(allow user-preference-read)");
    line("");
    line("(allow mach-lookup");
    for m in MACH {
        line(&format!("  (global-name {})", q(m)));
    }
    line(")");
    line("");
    line("; POSIX IPC: closed, then this chat's own names");
    line("(deny ipc-posix-shm)");
    line(&format!(
        "(allow ipc-posix-shm (ipc-posix-name-prefix \"/derm-{0}\") (ipc-posix-name-prefix \"derm-{0}\"))",
        spec.chat
    ));
    line(&format!(
        "(allow ipc-posix-sem (ipc-posix-name-prefix \"/derm-{0}\") (ipc-posix-name-prefix \"derm-{0}\"))",
        spec.chat
    ));
    line("");
    line("(allow iokit-open");
    line("  (iokit-registry-entry-class \"IOSurfaceRootUserClient\")");
    line("  (iokit-registry-entry-class \"RootDomainUserClient\")");
    line("  (iokit-user-client-class \"IOSurfaceSendRight\")");
    line(")");
    line("(allow iokit-get-properties)");
    line("(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))");
    line("");
    line("(allow sysctl-read");
    for n in SYSCTL {
        line(&format!("  (sysctl-name {})", q(n)));
    }
    for n in SYSCTL_PREFIX {
        line(&format!("  (sysctl-name-prefix {})", q(n)));
    }
    line(")");
    line("(allow sysctl-write (sysctl-name \"kern.tcsm_enable\"))");
    line("(allow distributed-notification-post)");
    line("");
    line("(allow file-ioctl");
    for d in [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/dtracehelper",
        "/dev/tty",
        "/dev/ptmx",
    ] {
        line(&format!("  (literal {})", q(d)));
    }
    line("  (regex #\"^/dev/ttys\")");
    line(")");
    line("(allow pseudo-tty)");
    line("");
    line("; Network: Unix sockets in the chat's own folders, loopback to its ports");
    line("(allow system-socket (socket-domain AF_UNIX))");
    for w in spec.write_roots {
        line(&format!(
            "(allow network-bind (local unix-socket (subpath {})))",
            q(w)
        ));
        line(&format!(
            "(allow network-outbound (remote unix-socket (subpath {})))",
            q(w)
        ));
    }
    // G2a line 6: the chat's daemon bridge, by the socket's literal path
    // (V under derm's profile on macOS 26.7.3 and 27.0.1: probe 3's P-3).
    if let Some(b) = spec.bridge {
        if crate::run::mutation::on(crate::run::mutation::LITERAL_WIDE) {
            line(&format!(
                "(allow network-outbound (remote unix-socket (subpath {})))",
                q(super::MAC_BRIDGES)
            ));
        } else {
            line(&format!(
                "(allow network-outbound (remote unix-socket (path-literal {})))",
                q(&format!("{b}/daemon.sock"))
            ));
        }
    }
    let mut ports: Vec<u16> = spec.loopback_ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    for p in ports {
        line(&format!(
            "(allow network-outbound (remote ip \"localhost:{p}\"))"
        ));
    }
    line("");
    line("; File read: all but other chats' and projects' folders");
    line("(allow file-read*)");
    for d in spec.deny_read {
        line(&format!("(deny file-read* (subpath {}))", q(d)));
    }
    // G2a line 6 (bridge note section 5 (A), R2-L2): no read of another
    // chat's bridge folder, so a sibling chat cannot read its `chat.token`.
    // The base's own listing and this person's folder's own name stay
    // readable for the gate's `bridge_owners` (`owner.rs:275-313`).
    if let Some(b) = spec
        .bridge
        .filter(|_| !crate::run::mutation::on(crate::run::mutation::READ_DENY_OFF))
    {
        let base = super::MAC_BRIDGES;
        let uid_dir = b.rsplit_once('/').map(|(a, _)| a).unwrap_or_default();
        line(&format!(
            "(deny file-read* (require-all (subpath {}) (require-not (literal {})) (require-not (literal {})) (require-not (subpath {}))))",
            q(base),
            q(base),
            q(uid_dir),
            q(b)
        ));
    }
    line("");
    line("; File write: the chat's own folders, the store (gated below), the terminal");
    for w in spec.write_roots {
        line(&format!("(allow file-write* (subpath {}))", q(w)));
    }
    line(&format!("(allow file-write* (subpath {}))", q(spec.store)));
    line("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (regex #\"^/dev/ttys\"))");
    line("");
    line(AFTER_EVERY_ALLOW);
    let mut carve = String::new();
    for w in spec.write_roots.iter().filter(|w| inside_or_at(w, home)) {
        let _ = write!(carve, " (require-not (subpath {}))", q(w));
    }
    let _ = write!(carve, " (require-not (subpath {}))", q(spec.store));
    line(&format!(
        "(deny file-write* (require-all (subpath {}){carve}))",
        q(home)
    ));
    t.push_str(&store_gates(spec.store, spec.store_reader));
    let mut line = |s: &str| {
        t.push_str(s);
        t.push('\n');
    };
    // G2b decisions 39 and 49: every task-port flavour, the name port
    // included, between any two processes, after every allow.
    for rule in TASK_PORT_DENIES {
        line(rule);
    }
    line("(deny process-exec (literal \"/bin/launchctl\"))");
    Ok(t)
}

/// The comment line that starts the profile's tail: every rule after it is
/// a deny (RCHK7-3); the macOS helper puts its own rules before it.
pub(crate) const AFTER_EVERY_ALLOW: &str =
    "; After every allow (the last match wins): the account home, the store, launchctl";

/// The store gate (C-1 (c)), the store's rename guard and PA-16's exec rule,
/// one per line, for after every allow.
pub(crate) fn store_gates(store: &str, reader: &str) -> String {
    let store_parent = store
        .rsplit_once('/')
        .map(|(a, _)| a)
        .filter(|a| !a.is_empty())
        .unwrap_or("/");
    let mut t = format!(
        "(deny file-read* file-write* (require-all (subpath {}) (require-not (process-path {}))))\n",
        q(store),
        q(reader)
    );
    let _ = writeln!(
        t,
        "(deny file-write-unlink (literal {}) (literal {}))",
        q(store),
        q(store_parent)
    );
    // G2b PA-16 (design section 3.2; Look out for 5): only sandbox-exec,
    // starting the harness, or the harness itself (Claude Code 2.1.322's
    // Grep and Glob run its own program as `rg`) may run the harness
    // program. Any other process of the chat that ran it would pass the
    // store gate above, and could clone or rename a store file out (PR-4b);
    // PR-15 tried every route a tool command has (direct, `exec -a rg`, a
    // link, `sandbox-exec -p`, `posix_spawn`) and this line refused each.
    let _ = writeln!(t, "{}", reader_exec_rule(reader, false));
    t
}

/// PA-16's exec rule for `reader` (see [`store_gates`]): only
/// `sandbox-exec`, or with `strict` false the program itself too, may run
/// it. G2b P-A (Pi design 3.3 (a), decision 26): `strict` is Pi's form,
/// with no self-exemption, so Pi's own node cannot start a child node that
/// passes the store gate; the macOS helper writes it for a Pi chat
/// (`run::user::macos::launch::helper_profile`).
pub(crate) fn reader_exec_rule(reader: &str, strict: bool) -> String {
    let own = if strict {
        String::new()
    } else {
        format!(" (require-not (process-path {}))", q(reader))
    };
    format!(
        "(deny process-exec (require-all (literal {}) (require-not (process-path \"/usr/bin/sandbox-exec\")){own}))",
        q(reader)
    )
}

/// G2b decisions 39 and 49 (design `g2b_settings_port_design.md` 2.8): the
/// four task-port operations a chat's process could use on another process
/// of the chat, Claude Code included. Under `(allow default)`, `(deny
/// mach-priv-task-port)` alone refused all four flavours to an unentitled
/// caller and every read by Apple's entitled `heap` and `vmmap` (probe round
/// 2, run 49633667356, xcode-27: V there; macos-26 not run); the other
/// three are written too, so no later allow reopens one. The operation
/// names compile in a profile (the same probe). Under derm's `(deny
/// default)` the effect is M13's, on root-macos (I until it runs). Placed
/// after every allow of [`super::chat_profile`]; the macOS helper writes
/// them again after its own allows (`run::user::macos::launch`).
pub(crate) const TASK_PORT_DENIES: [&str; 4] = [
    "(deny mach-priv-task-port)",
    "(deny mach-task-read)",
    "(deny mach-task-inspect)",
    "(deny mach-task-name)",
];

#[cfg(test)]
mod tests {
    use super::super::ProfileSpec;

    const HOME: &str = "/private/var/lib/derm/agents/max";

    fn spec<'a>(w: &'a [String], store: &'a str, chat: &'a str) -> ProfileSpec<'a> {
        ProfileSpec {
            chat,
            write_roots: w,
            deny_read: &[],
            loopback_ports: &[41011, 41011],
            store,
            store_reader: "/usr/local/lib/derm/harness/claude-code/claude",
            account_home: HOME,
            bridge: None,
        }
    }

    #[test]
    fn a_profile_that_would_open_the_home_or_take_a_bad_path_is_refused() {
        let store = format!("{HOME}/signin/claude-code");
        let ok = vec![format!("{HOME}/chats/c1")];
        let text = super::super::chat_profile(&spec(&ok, &store, "c1")).unwrap();
        // A port given twice is written once.
        assert_eq!(text.matches("localhost:41011").count(), 1, "{text}");
        assert!(text.ends_with("(deny process-exec (literal \"/bin/launchctl\"))\n"));
        // No allow of any kind after the home's deny (RCHK7-3).
        let at = text.find("(deny file-write* (require-all").unwrap();
        assert!(!text[at..].contains("(allow"), "{text}");
        for bad in [
            vec![HOME.to_string()],
            vec![format!("{HOME}/Library/LaunchAgents")],
            vec!["/private/var/lib/derm/agents".to_string()],
            vec![format!("{HOME}/chats/../x")],
            vec![format!("{HOME}/chats/\"x")],
            vec!["relative".to_string()],
        ] {
            assert!(
                super::super::chat_profile(&spec(&bad, &store, "c1")).is_err(),
                "{bad:?}"
            );
        }
        assert!(super::super::chat_profile(&spec(&ok, "/Users/p/store", "c1")).is_err());
        assert!(super::super::chat_profile(&spec(&ok, HOME, "c1")).is_err());
        assert!(super::super::chat_profile(&spec(&ok, &store, "c1\")(allow default")).is_err());
        let mut zero = spec(&ok, &store, "c1");
        zero.loopback_ports = &[0];
        assert!(super::super::chat_profile(&zero).is_err());
    }
}
