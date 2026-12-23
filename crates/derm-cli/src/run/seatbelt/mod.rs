//! The per-chat Seatbelt profile of a macOS agent-account chat (contract
//! C7; `research-notes/CH_macos_accounts_base.md` sections 4, 6 and 12).
//! Declared by the B base, built by lane B1. Compiled on every system, so
//! its text is tested on Linux too; only `/usr/bin/sandbox-exec` applies it,
//! on macOS (CH 4: srt 0.0.81's `generateSandboxProfile` is the model, read
//! at `dist/sandbox/macos-sandbox-utils.js:753-1045`; srt itself does not
//! run in an account chat, CHK-12).
//!
//! Tony's call C-1 is (c) (`plans/parallel_build_accounts.md` 8.11): one
//! profile per chat, with a file rule in it that lets only the harness's
//! own root-owned program read or write the sign-in store, written with
//! `require-all` (`plans/parallel/acctB0_runs2.md` step 11: filters side by
//! side in one rule mean any-of).
//!
//! What the profile does not separate (B0 steps 6, 8 and 8b, V by run on
//! macOS 26.5.1): a same-account sibling's argv and environment
//! (`KERN_PROCARGS2`) and its open files (`lsof -p`), whatever rule is
//! written. So no per-chat secret travels in argv or the environment; it
//! goes by a file or a socket in the chat's own folder (contract C5).

/// What a chat's profile is built from. Every path is a real path (rules
/// cases 111 and 170: `/private/tmp`, not `/tmp`).
pub(crate) struct ProfileSpec<'a> {
    /// The chat's id; its POSIX shared-memory and semaphore names start
    /// with `/derm-<chat>` (B0 step 8b: `(deny ipc-posix-shm)` then an allow
    /// by prefix closes shm between chats).
    pub chat: &'a str,
    /// Folders the chat may write: its project home, temp and runtime
    /// folders, and its own folder where its credential file and socket
    /// live.
    pub write_roots: &'a [String],
    /// Folders no process of the chat may read: other projects' homes,
    /// other chats' folders, other accounts' homes.
    pub deny_read: &'a [String],
    /// Loopback ports the chat may reach (call B-C4 (c), Revise 4): its own
    /// derm-egress and sign-in tunnel ports, and the daemon's shared tap
    /// and OTLP ports; each by `(remote ip "localhost:<port>")`, never
    /// `localhost:*`, never a `(local ip ...)` filter on outbound (srt 0.0.81
    /// `macos-sandbox-utils.js:942-950`: that filter admits every outbound
    /// connect). Nothing else leaves the chat (CHK-9: never
    /// `(allow network*)`). That Seatbelt holds the port per rule on 26.5.1
    /// is I until M1.
    pub loopback_ports: &'a [u16],
    /// The account's sign-in store for this harness (contract C10), by its
    /// real path, e.g. `/private/var/lib/derm/agents/<slug>/signin/claude-code`.
    pub store: &'a str,
    /// The one program that may read, write, rename or link in `store`:
    /// the harness's root-owned copy (contract C6). For Pi and any npm
    /// harness this is the root-owned `node`, so every node script of the
    /// chat passes (I; the start line says so).
    pub store_reader: &'a str,
    /// The account's home (contract C3, by its real path,
    /// `/private/var/lib/derm/agents/<slug>`). Revise 7 (RCHK6-2): no
    /// process of the chat writes anywhere under it but inside a
    /// `write_roots` folder (its project home, its own folder) or the store
    /// (whose own gate then admits only `store_reader`), so a chat leaves no
    /// LaunchAgent plist (`<home>/Library/LaunchAgents`, launchd's folder
    /// for the uid, not the project home `HOME` names) and no shell start
    /// file for another project's chat of the account. Written as one deny
    /// with carve-outs, srt 0.0.81's shape for a deny that must not reopen
    /// what an allow grants (`carveFilter`, `macos-sandbox-utils.js:126-134`:
    /// `(require-all FILTER (require-not ...))`), after every write allow.
    /// Also `(deny process-exec (literal "/bin/launchctl"))`: a chat loads
    /// no job into the account's launchd domain with Apple's tool (I: the
    /// path on 26.5.1, and that launchd's own interface, reachable from any
    /// program, is not walled by Seatbelt, are NF; the sweep's `bootout`
    /// at the next idle start and M1 step 8 cover it).
    pub account_home: &'a str,
    /// G2a line 6: the chat's daemon bridge folder,
    /// `<MAC_BRIDGES>/<person uid>/<chat part>-<16 hex>`, when it has one.
    /// The profile then admits one connect, to `<folder>/daemon.sock`, by
    /// its literal path, and denies reads of every other chat's bridge
    /// folder (the bridge note section 5 (A)); the helper checked the folder.
    pub bridge: Option<&'a str>,
}

/// The macOS bridge base, root's, with one folder per person under it
/// (`/private/var/lib/derm/bridges/<uid>`, 0711, the person's; made by
/// `packaging/macos/agent-user/install.sh`). `derm_core::owner::BRIDGES` on
/// macOS and `run::user::bridge::BASE_ROOT` there name the same folder.
pub(crate) const MAC_BRIDGES: &str = "/private/var/lib/derm/bridges";

/// The profile's SBPL text (contract C7), srt 0.0.81's base
/// (`generateSandboxProfile`, `macos-sandbox-utils.js:753-1045`) with
/// derm's walls, in this order, since the last matching rule wins (srt
/// `:665-690`, `:683`; I): `(deny default)`; process, Mach, sysctl and
/// device rules as srt's (process info and signals only `(target
/// same-sandbox)`, and no task port: G2b decisions 39 and 49); POSIX shm and semaphores closed, then the
/// chat's own `/derm-<chat>` prefix; Unix sockets inside the write roots
/// only; loopback outbound to each given port by `(remote ip
/// "localhost:<port>")`; reads allowed but `deny_read`; writes in the write
/// roots, the store and the pty; then, after every allow, the account
/// home's write deny with its carve-outs (RCHK6-2), the store gate in
/// `require-all` (C-1 (c)), the store's rename guard and the `launchctl`
/// exec deny, with the four task-port denies ([`TASK_PORT_DENIES`]) before
/// it. No `(allow file*` after the home deny (RCHK7-3). `Err` for a
/// path that is not plain and absolute, a chat id outside `[A-Za-z0-9_-]`,
/// port 0, a store outside the account home, or a write root that is the
/// home itself or its `Library`.
pub(crate) fn chat_profile(spec: &ProfileSpec<'_>) -> Result<String, String> {
    profile::chat_profile(spec)
}

mod profile;
pub(crate) use profile::{reader_exec_rule, AFTER_EVERY_ALLOW, TASK_PORT_DENIES};
