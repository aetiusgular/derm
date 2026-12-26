//! A chat as one of the agent accounts, in its own Landlock domain
//! (accounts build, lane L1; note CB sections 5 and 6).
//!
//! `derm run`, as the person:
//!
//! 1. chooses the account (`accounts::choose`) and checks it: a user here
//!    with the uid and home the file names, its primary group
//!    `derm-agents` (the group the outbound block matches by `skgid`, which
//!    is the socket owner's group), in no group that leads to root or to the
//!    person (`anchor::refusal`);
//! 2. reads the kernel's Landlock ABI; below 6 (Linux 6.12) it refuses, and
//!    nothing is asked (C37 (a));
//! 3. checks, as the account, what lane V's probe checks (it cannot reach
//!    the daemon's folder, the token, `~/.derm`, the policy or the person's
//!    logins; it can write the chat's folders; it has the harness);
//! 4. opens the chat's bridge (`bridge.rs`);
//! 5. starts `sudo -n -u <account> -- <derm> landlock -- /usr/bin/env
//!    PATH=<the account's> <harness> <args>`, with the domain's spec, the
//!    chat token and the bridge's paths in the environment only.
//!
//! The helper is derm's own binary from a place only root can change, so no
//! chat can swap the program the next chat's domain comes from.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::super::plan::Plan;
use super::accounts::{self, Account};
use super::{anchor, bridge, landlock, policy_file, project, Context};

/// Exit code for a start the kernel stops (the same as case 129's).
const STOPPED: u8 = super::super::boundary::STOPPED;

/// Why no chat starts on an agent account with this kernel, or `None`.
pub(crate) fn kernel_refusal() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    no_account_chats(landlock::abi(), release.trim())
}

/// [`kernel_refusal`] for a Landlock ABI and a kernel release. An account
/// chat needs ABI 6 (Linux 6.12; Tony's C34 (a) and C37 (a)): below it one
/// process of the account can signal another, and an agent could reach the
/// sign-ins. The ABI decides, since a distribution may carry a newer Landlock
/// on an older kernel; the release only picks the text. derm prints the
/// upgrade command and never runs it. `derm init`, `derm agents add` and
/// `derm doctor` say the same before an account is set up.
fn no_account_chats(abi: i64, release: &str) -> Option<String> {
    if abi >= landlock::SCOPES_ABI {
        return None;
    }
    let mut n = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|x| x.parse::<u32>().unwrap_or(0));
    let version = (n.next().unwrap_or(0), n.next().unwrap_or(0));
    Some(if abi < 1 && version >= (6, 12) {
        format!("an agent account cannot keep the agent from its sign-ins without Landlock, and it is switched off in this kernel ({release}), so no chat starts on one here. Check: there must be landlock in /sys/kernel/security/lsm (if that file is missing, derm doctor <agent> says). To switch it on, add landlock to the lsm= list on the kernel's command line, then reboot")
    } else {
        let has = if abi < 1 {
            "has no Landlock".to_string()
        } else {
            format!("has Landlock ABI {abi}, and ABI 6 is needed")
        };
        format!("an agent account cannot keep the agent from its sign-ins on this kernel ({release}), which {has}, so no chat starts on one here. It needs Linux 6.12 or newer with Landlock on. Check: uname -r. Upgrade: on Ubuntu 24.04, sudo apt install --install-recommends linux-generic-hwe-24.04 (a newer kernel), then reboot. Ubuntu 22.04 has no kernel new enough: move to 24.04 with that kernel, or to 26.04. Elsewhere: any kernel from 6.12 with Landlock on")
    })
}
/// C33 (a): whether this account chat starts with no derm gate, by its own
/// `--ungated`. A harness derm does not gate on an account, and a plain
/// command (`other`), is refused without it; Pi with no root-owned package
/// keeps call 6a's refusal, which names the install line. `off` is why the
/// person's own words leave the harness without its gate (review U-1).
fn ungated_decision(
    harness: &str,
    gated: bool,
    off: Option<&str>,
    flag: bool,
    recorded: bool,
) -> Result<bool, String> {
    if let Some(why) = off {
        if !flag {
            return Err(format!(
                "{why}. An agent account starts {harness} only with derm's gate: leave that out, or start this one chat with {UNGATED_FLAG}, which has no derm gate; not starting the harness"
            ));
        }
    } else if gated && recorded {
        return Ok(false);
    } else if gated {
        return Err("a chat on an agent account needs derm's daemon: its gate finds your policy and its token in a folder derm run makes with it, and without that folder refuses every call (leave out --no-daemon); not starting the harness".into());
    } else if harness == "pi" {
        pi_gate_decision(None, flag)?;
    } else if !flag {
        let what = if harness == "other" {
            "a plain command"
        } else {
            harness
        };
        return Err(format!(
            "derm has no gate for {what} on an agent account, so its calls would run with no ask, no refusal and no gate record. Claude Code, Codex and Pi have one there (derm run claude-code, codex or pi); {UNGATED_FLAG} starts this one chat with no derm gate; not starting the harness"
        ));
    }
    if !recorded {
        return Err(format!(
            "{UNGATED_FLAG} needs derm's daemon, so that run.start records it (leave out --no-daemon); not starting the harness"
        ));
    }
    Ok(true)
}

/// Why the person's own words would start `harness` on an account without
/// derm's gate (review U-1 for Codex; the lane 4 review's high finding for
/// Pi), refused by [`ungated_decision`] unless the chat has `--ungated`.
fn off_words(harness: &str, words: &[String]) -> Option<String> {
    match harness {
        "codex" => super::codex_words::gate_off(words),
        "pi" => super::pi_words::gate_off(words),
        _ => None,
    }
}

/// C38 (b): the one line for a chat a program drives.
const DRIVEN: &str = "derm run: a program drives this chat: derm's gate in it comes from root's policy file, which that program cannot change; what the program does by itself, with no agent call, derm does not gate.";

/// C47: the refusal of one of Codex's words that let another program drive it.
fn no_codex_driver(word: &str) -> String {
    format!("{word} lets another program drive Codex, which is not supported on an agent account yet. Run Codex in a terminal. Without an account, a program that drives Codex can turn derm's gate off, save a sign-in that later Codex chats use and write .env in your Codex home, which every later Codex start reads. If {word} is part of your prompt, put the prompt in quotes with other words; not starting the harness")
}

/// Finding B of the lane 4 review (G4): the refusal of Claude Code's Remote
/// Control words on an account.
fn no_remote_control(word: &str) -> String {
    format!("{word} turns on Claude Code's Remote Control, which lets claude.ai or the Claude app drive the chat; that is not supported on an agent account. Run Claude Code in a terminal without it. If {word} is part of your prompt, put the prompt in quotes with other words; not starting the harness")
}

/// Whether a program drives the chat, or why such a chat does not start on an
/// account: Codex's words for it (C47), and a driven Claude Code chat, which
/// is refused on an account (C48; Tony's (b)). `--ungated` changes
/// neither. `kernel` is [`admit`]'s: its refusal comes first.
fn driven_by_program(
    kernel: Option<&str>,
    harness: &str,
    words: &[String],
) -> Result<bool, (u8, String)> {
    if harness == "codex" && kernel.is_none() {
        if let Some(w) = super::codex_words::driver_word(words) {
            return Err((1, no_codex_driver(w)));
        }
    }
    if harness == "claude-code" && kernel.is_none() {
        if let Some(w) = crate::run::own_driven::claude_rc_word(words) {
            return Err((1, no_remote_control(w)));
        }
    }
    let driven = super::codex_words::driven(harness, words);
    if driven && kernel.is_none() {
        policy_file::plan_known(harness).map_err(|why| (1, policy_file::refusal(&why)))?;
    }
    Ok(driven && kernel.is_none())
}

/// What an ungated account chat leaves open, said before it starts.
fn ungated_lines(harness: &str) -> [String; 3] {
    let what = if harness == "other" {
        "this command"
    } else {
        harness
    };
    [
        format!("derm run: NO DERM GATE in this chat ({UNGATED_FLAG}): derm's gate asks about, refuses and records none of the calls {what} makes."),
        "derm run: Not protected: the project's files; the project's home on the account, which its later chats read; the harness's own sign-in on the account; services on this machine's loopback.".into(),
        "derm run: Still held: the chat's Landlock domain, the account's firewall table and the files of your home outside the project. This holds for this chat only.".into(),
    ]
}

/// Whether the account chat starts: the kernel first (`kernel`, why not, from
/// [`kernel_refusal`]), then derm's gate. Nothing is asked. The `bool` is
/// whether it runs ungated by its flag.
fn admit(
    kernel: Option<String>,
    harness: &str,
    gated: bool,
    off: Option<&str>,
    ungated_flag: bool,
    recorded: bool,
    say: &mut dyn FnMut(&str),
) -> Result<bool, (u8, String)> {
    if let Some(why) = kernel {
        return Err((
            STOPPED,
            format!("{why}. No flag, setting or earlier answer changes this ({UNGATED_FLAG} and boundary.preAnswer among them); not starting the harness"),
        ));
    }
    let by_flag =
        ungated_decision(harness, gated, off, ungated_flag, recorded).map_err(|e| (1, e))?;
    if by_flag {
        for line in ungated_lines(harness) {
            say(&line);
        }
    } else if ungated_flag {
        say(&format!(
            "derm run: {UNGATED_FLAG} changes nothing here: this chat has derm's gate."
        ));
    }
    Ok(by_flag)
}

/// The chat as `account` (module text). `found` is the file's accounts.
pub(crate) fn wrap(
    launch: &mut Plan,
    ctx: &Context,
    found: &[Account],
) -> Result<Option<Value>, (u8, String)> {
    let fail = |why: String| -> Result<Option<Value>, (u8, String)> {
        Err((1, format!("{why}; not starting the harness")))
    };
    let settings = Path::new(ctx.home).join(".derm").join("settings.json");
    let (default, warn) = accounts::default_from(&settings);
    if let Some(w) = warn {
        eprintln!("derm run: {w}");
    }
    let flag = ctx.account.map(str::to_string);
    let acct = match accounts::choose(found, flag.as_deref(), default.as_deref()) {
        Ok(Some(a)) => a.clone(),
        Ok(None) => return Ok(None),
        Err(e) => return fail(e),
    };
    if let Some(why) = check_account(&acct) {
        return fail(why);
    }
    // Step P1 (lane PA): the chat's project, before anything starts. A chat
    // on an agent account outside every named folder is refused (P-C2).
    let registry = crate::project::load(&crate::project::path_in(Path::new(ctx.home)))
        .map_err(|why| (1, format!("{why}; a chat on an agent account needs its project, so not starting the harness")))?;
    let found = crate::project::find(&registry, Path::new(ctx.cwd));
    let Some(project) = found.project().cloned() else {
        return Err((
            1,
            format!(
                "{} is in no project; name one with: derm project add {}",
                ctx.cwd, ctx.cwd
            ),
        ));
    };
    let harness = launch
        .env_set
        .iter()
        .find(|(k, _)| k == "DERM_HARNESS")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "other".to_string());
    let helper = helper_binary().map_err(|e| (1, e))?;
    let pi_pkg = if harness == "pi" {
        match project::pi_package(project::PI_PACKAGE) {
            Ok(p) => Some(p),
            Err(why) => {
                if std::fs::symlink_metadata(project::PI_PACKAGE).is_ok() {
                    eprintln!("derm run: derm's Pi package is not used: {why}");
                }
                None
            }
        }
    } else {
        None
    };
    // C33 (a): before anything runs as the account.
    let gated = project::harness_gate(&harness, &helper, pi_pkg.as_deref(), None).how != "none";
    if pi_pkg.is_some() {
        let trusted = |p: &str| super::trusted_tool(p, false).is_ok();
        pi_finds(PI_LOOKS, &helper, &trusted).map_err(|e| (1, e))?;
    }
    let off = off_words(&harness, ctx.words);
    let kernel = kernel_refusal();
    let driven = driven_by_program(kernel.as_deref(), &harness, ctx.words)?;
    let ungated_by_flag = admit(
        kernel,
        &harness,
        gated,
        off.as_deref(),
        ctx.ungated,
        ctx.token.is_some(),
        &mut |line| eprintln!("{line}"),
    )?;
    // C38 (b): a Claude Code one is said and recorded, not refused.
    let driven = driven && !ungated_by_flag;
    if driven {
        eprintln!("{DRIVEN}");
    }
    // G4: then the gate is in root's policy file, or the chat does not start.
    let policy = driven
        .then(|| {
            let at = policy_file::Place::system();
            policy_file::ready(at, &harness, acct.slug(), &helper, &acct.home)
                .map_err(|why| (1, policy_file::refusal(&why)))
        })
        .transpose()?;
    let sudo = super::trusted_tool(super::SUDO, true).map_err(|e| (1, e))?;
    let env_tool = super::trusted_tool(super::ENV, false).map_err(|e| (1, e))?;
    let sh = super::trusted_tool(super::SH, false).map_err(|e| (1, e))?;
    let program = Path::new(&launch.program)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.starts_with('-'))
        .ok_or_else(|| (1, format!("{} is not a program name", launch.program)))?
        .to_string();
    // Step P2: the harness is a root-owned install outside every home, found
    // on the chat's own PATH; the checked path is the one that runs.
    let path = project::PATH.to_string();
    let (program_path, program_real) = root_install(&program, &path).map_err(|e| (1, e))?;
    // BT-15: an npm harness's whole package, not only its entry script.
    if let Some(pkg) = npm_package(Path::new(&program_real)) {
        closed_package(&pkg, 0).map_err(|e| (1, e))?;
        // R3-3 (P review 3): Codex's launcher finds its native binary by
        // Node's module search, which goes past the walked package.
        if harness == "codex" {
            codex_binary_inside(&pkg).map_err(|e| (1, e))?;
        }
    }
    let interpreter = interpreter(Path::new(&program_real)).map_err(|e| (1, e))?;
    // Request PB-4 (contracts/projects.md 2.3): Pi below 1.5.1 locks the
    // link's path, not the store's file, so two projects can lose a sign-in
    // write (note CD C1; Pi 1.5.1 `CHANGELOG.md:96`). The version is read
    // from the install's own package.json, nothing is run.
    if harness == "pi" {
        pi_floor(Path::new(&program_real)).map_err(|e| (1, e))?;
    }
    // Tony's call 4a: the store variable is verified at one release; another
    // is named, and the chat still starts.
    let claude_version = (harness == "claude-code")
        .then(|| crate::agents::signin::claude_version_of(Path::new(&program_real)));
    if let Some(found) = &claude_version {
        if let Some(note) = crate::agents::signin::claude_store_note(found.as_deref()) {
            eprintln!("derm run: {note}");
        }
    }

    // As the account, before any domain: what it must not reach, what it
    // must write (lane V's probe, unchanged).
    let home = ctx.home.trim_end_matches('/');
    let mut hidden: Vec<String> = Vec::new();
    if let Some(d) = ctx.daemon_dir {
        hidden.push(d.to_string());
        hidden.push(format!("{d}/daemon.token"));
    }
    hidden.push(format!("{home}/.derm"));
    hidden.push(ctx.policy.to_string());
    for h in super::super::harness::HARNESSES {
        if let Some(c) = h.credential {
            hidden.push(format!("{home}/{c}"));
        }
    }
    hidden.sort();
    hidden.dedup();
    let mut writable: Vec<String> = vec![ctx.cwd.to_string()];
    writable.extend(ctx.folders.iter().cloned());
    writable.sort();
    writable.dedup();
    let exposed = super::exposed_candidates(home, &hidden);
    let probe = super::Probe {
        sudo: &sudo,
        sh: &sh,
        user: &acct.name,
        path: &path,
        program: &program,
        hidden: &hidden,
        writable: &writable,
        exposed: &exposed,
    };
    let found_probe = probe.run().map_err(|e| (1, e))?;
    if let Some(why) = found_probe.refusal(&acct.name, &program) {
        return fail(why);
    }
    if let Some(note) = found_probe.exposed_note(&acct.name) {
        eprintln!("derm run: {note}");
    }

    let me = super::euid();
    let mut set: Vec<(String, String)> = Vec::new();
    let mut bridge_dir: Option<String> = None;
    if let (Some(sock), Some(token)) = (ctx.daemon_socket, ctx.token) {
        let base = PathBuf::from(bridge::BASE_ROOT).join(me.to_string());
        let b = bridge::open(&bridge::Spec {
            base: &base,
            base_parent_owner: 0,
            chat: ctx.chat,
            agent_uid: acct.uid,
            daemon_socket: Path::new(sock),
            token,
            policy: Some(Path::new(ctx.policy)),
            own_prompt: ctx.own_prompt,
        })
        .map_err(|e| (1, format!("the chat's bridge: {e}")))?;
        set = super::bridge_env(&b, &launch.env_set);
        bridge_dir = Some(b.dir().to_string_lossy().into_owned());
        if let Ok(mut slot) = super::BRIDGE.lock() {
            *slot = Some(b);
        }
        // SAFETY: as in lane V's path: a plain function, once, at exit.
        unsafe {
            libc::atexit(super::finish_at_exit);
        }
    }
    // Case 283: the chat's own way to its harness's sign-in host, for a
    // renewal; a brokered chat's derm-egress passes the same hosts through.
    let person_env = |k: &str| std::env::var(k).ok();
    // Tony's call 3b: each connection recorded, as source `run`.
    let recorder = ctx
        .sign_in_sink
        .clone()
        .map(|sink| crate::agents::tunnel::Recorder {
            sink,
            chat: ctx.chat.to_string(),
            harness: harness.clone(),
        });
    // Step S3: a renewal in ask mode waits for the approver at the tunnel.
    let route = sign_in_route(
        &harness,
        &launch.env_set,
        &person_env,
        recorder,
        ctx.renewal.clone(),
    )
    .map_err(|e| (1, e))?;
    let route_hosts = route.as_ref().map(|r| r.hosts.clone());
    if let Some(r) = &route {
        set.extend(r.env.iter().cloned());
        eprintln!(
            "derm run: {harness} renews its own sign-in through this chat's tunnel at {}, which admits only {} on 443, unread, and takes only this chat's proxy credential",
            r.tunnel.shown_url(),
            r.hosts
                .iter()
                .map(|h| h.trim_end_matches(":443"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if let Some(line) = super::super::harness::unread_backend_line(
            &harness,
            "this chat's tunnel",
            "signin.connect",
        ) {
            eprintln!("{line}");
        }
    }
    if let Ok(mut slot) = SIGN_IN_ROUTE.lock() {
        *slot = route.map(|r| r.tunnel);
    }
    let pc = project::ProjectChat {
        account_home: &acct.home,
        project: &project.id,
        folders: &writable,
        harness: &harness,
        bridge: bridge_dir.as_deref(),
        require_scopes: true,
    };
    let daemon = gateway_daemon(&helper);
    let entry = daemon
        .as_deref()
        .and_then(|d| project::gateway_entry(&harness, d));
    let entry_rel = entry.as_ref().map(|e| e.rel.clone());
    let mut spec = project::project_chat_spec(&pc);
    spec.setup = Some(project::project_setup(&pc, entry));
    spec.reprobe_secs = landlock::reprobe::INTERVAL_SECS;
    // Lane PG (P9, P-C9): the chat's mount layer where bubblewrap makes one
    // here; without it a Pi chat runs on its domain alone, and says so, and
    // a Claude Code or Codex chat does not start (0.2.1, M-2).
    let usable = landlock::mount::usable(|p| super::trusted_tool(p, false));
    policy_file::needs_layer(&policy, &usable).map_err(|why| (1, policy_file::refusal(&why)))?;
    let layer = match usable {
        Ok(bwrap) => {
            // Call 1a and N-1 (d): the store, and a Codex chat's own Codex
            // home, out of the tool domain's reach.
            let cover = project::tool_cover(&pc);
            let l = landlock::mount::project_layer(
                &bwrap,
                &landlock::mount::ProjectLayer {
                    account_home: &acct.home,
                    project_dir: &derm_core::project::layout::project_dir(&acct.home, &project.id),
                    tool_hides: cover.hides,
                    tool_reads: cover.reads,
                },
            );
            // F-2 (P2R-2, wave A3): Codex's model picks each command's
            // shell; every name it can resolve, and `/bin/sh`, is derm's
            // tool entry in this layer.
            Some(if harness == "codex" { l.for_codex() } else { l })
        }
        Err(why) => {
            // Review round 3, L-7: a Claude Code or Codex chat stops just
            // below (`account_shell_refusal`), so its line names only why.
            if matches!(harness.as_str(), "claude-code" | "codex") {
                eprintln!("derm run: no mount layer for this chat ({why})");
            } else {
                eprintln!("derm run: no mount layer for this chat ({why}); it runs in its Landlock domain alone: a shared /tmp, the account's /dev/pts where its harness makes terminals, and resolved's and the system bus's sockets in reach");
            }
            None
        }
    };
    // F-1 fix round 3, review RR2-1: Codex's project config folders on its
    // folder chain, read-only in the layer for the chat's life.
    let layer = match layer {
        Some(mut l) if harness == "codex" => {
            let at = ctx.harness_args_at.unwrap_or(0).min(launch.args.len());
            codex_config_cover(&mut l, ctx.cwd, &launch.args[at..], &pc).map_err(|e| (1, e))?;
            if let Some(line) = codex_config_line(&l) {
                eprintln!("{line}");
            }
            Some(l)
        }
        other => other,
    };
    let layer = policy_file::in_layer(layer, &policy, bridge_dir.as_deref(), ctx.chat)
        .map_err(|why| (1, policy_file::refusal(&why)))?;
    let tool_dir = layer.as_ref().and_then(landlock::mount::Layer::tool_dir);
    // 0.2.1, review rounds 2 and 3: no tool shell entry, no account Claude
    // Code or Codex chat.
    project::account_shell_refusal(&harness, tool_dir.as_deref()).map_err(|e| (1, e))?;
    // Request PG-4 and call F-5 (a′; P2R-4's rest), in one place (fix round
    // 1, R-3): the layer, a Pi chat's `shellPath` (the tool shell), and its
    // own agent folder, a new `<account home>/pi-chats/<name>` in the chat's
    // write rights and, with the tool shell, out of the tool domain.
    project::with_layer(&mut spec, layer.clone(), &harness, &acct.home);
    let bwrap_version = layer
        .as_ref()
        .and_then(|l| landlock::mount::version(&l.bwrap));
    if let Some(l) = &layer {
        eprintln!(
            "derm run: this chat has its own mount layer (bubblewrap {}, run as {} before its domain): its own /tmp, /var/tmp and /dev (its own terminals only), resolved's and the system bus's sockets covered, and of the account's projects only this one{}",
            bwrap_version.as_deref().unwrap_or("of an unread version"),
            acct.name,
            match bwrap_version.as_deref() {
                Some(landlock::mount::VERIFIED_AT) => String::new(),
                _ => format!("; derm's layer is verified at bubblewrap {} and unverified at this one", landlock::mount::VERIFIED_AT),
            }
        );
        let _ = &l.bwrap;
    }
    if let Some(line) = store_line_with(&harness, &acct.home, tool_dir.is_some()) {
        eprintln!("{line}");
    }
    if harness == "codex" {
        let at = ctx.harness_args_at.unwrap_or(0).min(launch.args.len());
        if let crate::run::plan::CodexOwnSandbox::On(how) =
            crate::run::plan::codex_own_sandbox(&launch.args[at..])
        {
            return fail(format!(
                "{how} keeps Codex's own sandbox on, and it cannot run inside an account chat's Landlock domain (SBT-4: every command fails); leave it out, so the chat's domain and mount layer are its sandbox"
            ));
        }
    }
    let pts = spec.write.iter().any(|w| w == landlock::PTS);
    set.push((
        landlock::SPEC_VAR.to_string(),
        serde_json::to_string(&spec).map_err(|e| (1, e.to_string()))?,
    ));
    // Request PA-2: derm's gate on the harness's own command line, since
    // the project home is the chat's to write (`project::harness_gate`).
    let mut gate =
        project::harness_gate(&harness, &helper, pi_pkg.as_deref(), bridge_dir.as_deref());
    if let Some([_, over]) = &policy {
        project::from_policy_file(&mut gate, over);
    }
    if off.is_some() {
        // `--ungated` let the words through: no gate is claimed.
        gate.expected = false;
        gate.how = "none";
        gate.line.clear();
    }
    if harness == "codex" {
        // N-1 (d), review C-4: a project layer Codex would read that acts in
        // this chat's own domain stops the start (`codex_project`). Codex's
        // `-C`/`--cd` moves where it looks, so that folder is read too.
        let at = ctx.harness_args_at.unwrap_or(0).min(launch.args.len());
        // L-4 of the v6 review: `codex_cd` and `scan_line` stop at `--`.
        if let Some(why) = super::codex_words::option_after_double_dash(&launch.args[at..]) {
            return Err((1, why));
        }
        for dir in std::iter::once(PathBuf::from(ctx.cwd))
            .chain(codex_cd(&launch.args[at..]).map(|d| Path::new(ctx.cwd).join(d)))
        {
            super::codex_project::refusal(&dir).map_err(|e| (1, e))?;
        }
        // N-1 (d): derm's gateway entry and the provider pinned on Codex's
        // own line, beside derm's hooks; the whole line is read for a
        // provider already named (the tap's pairs go before the harness's
        // own words, `tap::environment`).
        let daemon = entry_rel.as_ref().and(daemon.as_deref());
        gate.args.extend(project::codex_pins(daemon, &launch.args));
    }
    if harness == "claude-code" {
        // 0.2.1 (home collision research, option 1 (a)): derm's own MCP
        // server inline on Claude Code's line, beside `--setting-sources=`
        // and `--strict-mcp-config` (`project::harness_gate`); the person's
        // own words that would undo them stop the start.
        let at = ctx.harness_args_at.unwrap_or(0).min(launch.args.len());
        crate::run::claude_gate::account_words_refusal(&launch.args[at..]).map_err(|e| (1, e))?;
        gate.args
            .extend(project::claude_mcp_config(daemon.as_deref()));
    }
    if harness == "pi" {
        let at = ctx.harness_args_at.unwrap_or(0).min(launch.args.len());
        if let Some(flag) = pi_trust_args(&launch.args[at..]).map_err(|e| (1, e))? {
            gate.args.push(flag.to_string());
        }
    }
    let after_gate = place_gate_args(&mut launch.args, ctx.harness_args_at, &harness, &gate.args);
    let mut assign = project::project_env(&pc);
    assign.extend(gate.env.iter().cloned());
    if let Some(dir) = &tool_dir {
        project::tool_shell_env(&harness, dir, &mut assign);
        if policy.is_some() && harness == "codex" {
            project::hook_shell_env(dir, &mut assign);
        }
    }
    // F-1 (PG-F2): with the tool shell, the helper lists Codex's MCP servers
    // in the chat's domain (no TCP) and starts each stdio one through the
    // prefix; the spec already in `set` is written again with it.
    if let (true, Some(dir)) = (harness == "codex", &tool_dir) {
        let mut m = codex_mcp_for(dir, assign.len() + interpreter.len(), after_gate);
        // R7-F1: the folders a command could make the project's root.
        m.covered = layer
            .iter()
            .flat_map(|l| l.config_dirs.iter().map(|c| c.dir.clone()))
            .collect();
        spec.codex_mcp = Some(m);
        let json = serde_json::to_string(&spec).map_err(|e| (1, e.to_string()))?;
        for (k, v) in set.iter_mut() {
            if k == landlock::SPEC_VAR {
                *v = json.clone();
            }
        }
    }
    if !gate.line.is_empty() {
        eprintln!("{}", gate.line);
    }
    // PC-1: what a hook reads in the bridge folder its arguments name.
    if let Ok(slot) = super::BRIDGE.lock() {
        if let Some(b) = slot.as_ref() {
            let home = assign.iter().filter(|(k, _)| k == "HOME");
            let home = home.map(|(_, v)| (crate::gate::given::STARTED_HOME, v.as_str()));
            let vars = launch.env_set.iter().chain(&set);
            b.give(vars.map(|(k, v)| (k.as_str(), v.as_str())).chain(home))
                .map_err(|e| (1, format!("the chat's bridge: {e}")))?;
        }
    }
    // Review R1 and R2 (case RV-1): Claude Code reads the project home's
    // settings, whose `env` would outrank argv; every variable derm sets
    // that is not a secret goes into derm's flag block too.
    if harness == "claude-code" {
        // 0.2.1, review round 1, L-3: unread now, so a note, not a stop.
        if let Some(note) = crate::run::claude_gate::old_settings_note(Path::new(ctx.cwd)) {
            eprintln!("{note}");
        }
        let mut env_now: Vec<(String, String)> = launch.env_set.clone();
        env_now.extend(set.iter().cloned());
        let store = vec![(
            crate::agents::signin::CLAUDE_STORE_VAR.to_string(),
            crate::agents::signin::store_dir(&acct.home, "claude-code"),
        )];
        crate::run::claude_gate::pin_account_env(
            &mut launch.args,
            &env_now,
            &assign,
            &store,
            ctx.token,
        )
        .map_err(|e| (1, e))?;
        if policy.is_some() {
            crate::run::claude_gate::drop_own_hooks(&mut launch.args).map_err(|e| (1, e))?;
        } else if let Some(dir) = &bridge_dir {
            crate::run::claude_gate::name_bridge(&mut launch.args, dir).map_err(|e| (1, e))?;
        }
    }
    rewrite(
        launch,
        &Route {
            sudo: &sudo,
            env_tool: &env_tool,
            helper: &helper,
            user: &acct.name,
            assign: &assign,
            interpreter: &interpreter,
            program: &program_path,
        },
        &set,
    );
    eprintln!(
        "derm run: {program} starts as {} ({}) in project {} ({}), in its own Landlock domain: other chats on the account cannot read its token, trace it, signal it or reach its abstract sockets; it writes its project's own home, temp and runtime folders, not the account home or another project's",
        acct.name,
        acct.subscription,
        project.id,
        project.folder.display(),
    );
    eprintln!("{}", sockets_line(layer.is_some(), landlock::abi()));
    if harness == "codex" {
        eprintln!(
            "{}",
            if tool_dir.is_some() {
                "derm run: Codex's own sandbox is off in this chat (it cannot start inside the domain, SBT-4); its commands and hooks run through derm's tool shell, each in a further domain of its own, so no command can signal the hook that gates another (SBT-3)"
            } else {
                "derm run: Codex's own sandbox is off in this chat (it cannot start inside the domain, SBT-4), and with no mount layer there is no tool shell: a command can end the shell of the hook that gates a later call, and Codex then runs that call (case 70, SBT-3)"
            }
        );
    }
    eprintln!(
        "{}",
        if layer.as_ref().is_some_and(|l| l.dev) {
            "derm run: /dev is this chat's own (its mount layer): /dev/pts holds only the terminals it makes, none of another chat's".to_string()
        } else if pts {
            format!("derm run: {harness} opens terminals for its commands, so this chat keeps /dev/pts: from it, a chat could open another chat's terminal on this account (P5's stopgap holds only while no chat of the account keeps it)")
        } else {
            "derm run: /dev/pts is out of this chat's domain: it cannot open another chat's terminal, and its own tools cannot make a new one (Claude Code's background sessions need one)".to_string()
        }
    );
    eprintln!(
        "derm run: the account's firewall table is checked again every {}s while the chat runs, from outside its domain; the chat is stopped if it no longer holds",
        landlock::reprobe::INTERVAL_SECS,
    );
    if entry_rel.is_none() {
        eprintln!(
            "derm run: derm's project tools (derm_project) are not set up for {harness} here: {}",
            if daemon.is_none() {
                "no root-owned derm-daemon beside derm"
            } else {
                "derm writes no entry for this harness"
            }
        );
    }
    Ok(Some(json!({
        "user": acct.name,
        "uid": acct.uid,
        "how": anchor::HOW_SUDO,
        "account": acct.slug(),
        // Lane PG (P9): the chat's mount layer, or null and why not.
        "mount": layer.as_ref().map(|l| json!({
            "bwrap": l.bwrap,
            "version": bwrap_version,
            "verifiedAt": landlock::mount::VERIFIED_AT,
            "tmpfs": l.tmpfs,
            "dev": l.dev,
            "projectOnly": l.project.is_some(),
            "toolShell": tool_dir.is_some(),
        })),
        "landlock": {
            // Lane PG (P8, P-C8): ABI 9's pathname-socket right in use.
            "socketRight": landlock::abi() >= landlock::RESOLVE_UNIX_ABI,
            "abi": landlock::abi(),
            "scoped": true,
            "answeredBy": "kernel",
            "pts": pts,
            "reprobeSeconds": landlock::reprobe::INTERVAL_SECS,
        },
        "project": {
            "id": project.id.as_str(),
            "folder": project.folder.to_string_lossy(),
            "found": found.how(),
            "home": layout_home(&acct.home, &project.id),
            "gatewayEntry": entry_rel,
        },
        "harnessExe": program_real,
        // R3-4: the root-owned derm that sets the chat up as the account;
        // its `O_PATH` looks on the way to its rules are not reads.
        "helperExe": helper,
        // BT-5's sudo half: the route's own sudo by its real path, and the
        // person who runs it, so its reads of its sudoers files at the
        // chat's start are not sensitive opens.
        "sudoExe": super::trusted_tool(super::SUDO, true).ok(),
        // SAFETY: getuid(2) takes nothing and always succeeds.
        "personUid": unsafe { libc::getuid() },
        // Tony's call 4a: the Claude Code release found, against the one the
        // store variable was verified at.
        "storeVariable": claude_version.as_ref().map(|found| json!({
            "verifiedAt": crate::agents::signin::CLAUDE_STORE_VERIFIED_AT,
            "found": found,
        })),
        "gate": {"expected": gate.expected, "how": gate.how},
        // Tony's call 1a (lane PG): hidden from the commands the harness's
        // tools run where the tool shell is in place; `signin.read` flags
        // a read either way.
        "signInStore": store_line(&harness, &acct.home).map(|_| json!({
            "hiddenFromTools": store_hidden_from_tools(&harness, tool_dir.is_some()),
            "notHiddenFrom": store_not_hidden_from(&harness),
            "detectedBy": "signin.read",
        })),
        // Calls 6a and C33 (a): started with `--ungated`, with no derm gate.
        "ungatedByFlag": ungated_by_flag,
        // C38 (b): a program drives the chat, and can turn the gate off.
        "drivenByProgram": driven,
        // G4: root's policy file with the gate, and where the chat sees it.
        "policyFile": policy,
        // Case 283: the chat's own sign-in tunnel's hosts, or null (a
        // brokered chat's derm-egress, or a harness with none).
        "signInTunnel": route_hosts,
        // Request PC R2: the daemon reads the chat's own bridge from here.
        "bridge": bridge_dir,
    })))
}

/// Tony's call 1a, not built (note CE section 2): what the start says of the
/// sign-in store's reach. Neither Claude Code's sandbox nor Codex's runs
/// inside the chat's Landlock domain (a domain may not mount, and both start
/// bubblewrap; Codex's Landlock-only mode refuses read restrictions), so the
/// store stays readable to every command the chat runs until lane PG's mount
/// layer; Pi has no sandbox of its own. `signin.read` flags a read by
/// anything but the harness (lane PC). `None` for a harness with no store.
pub(crate) fn store_line(harness: &str, account_home: &str) -> Option<String> {
    store_line_with(harness, account_home, false)
}

/// [`store_line`], with the tool shell in place or not (lane PG, call 1a).
pub(crate) fn store_line_with(harness: &str, account_home: &str, hidden: bool) -> Option<String> {
    if !derm_core::project::layout::SIGNIN_HARNESSES.contains(&harness) {
        return None;
    }
    let dir = crate::agents::signin::store_dir(account_home, harness);
    if hidden {
        let outside = store_not_hidden_from(harness).join("; ");
        let lead = if store_hidden_from_tools(harness, true) {
            "is hidden from the commands its tools run"
        } else {
            "is hidden from most of the commands its tools run, not all"
        };
        return Some(format!(
            "derm run: {harness}'s sign-in store {dir} {lead}: those it runs by its shell route run through derm's tool shell, in a further domain without it. Still in reach: {outside}. A read by anything but {harness} is flagged (signin.read)"
        ));
    }
    let why = if harness == "pi" {
        "Pi has no sandbox of its own"
    } else {
        "its own sandbox cannot run inside this chat's Landlock domain, and this chat has no mount layer, where derm's tool shell would hide it"
    };
    Some(format!(
        "derm run: {harness}'s sign-in store {dir} is readable by every command this chat runs ({why}); a read by anything but {harness} is flagged (signin.read)"
    ))
}

/// Review P2R-2: whether the start may say the store is hidden from the
/// chat's tool commands. Not for Codex: one exec_command argument (`shell`,
/// any name Codex does not resolve to bash) runs `/bin/sh` in the chat's
/// own domain (`shell_detect.rs:328-346` at 0.167.2), and derm's hook does
/// not see that argument (`exec_command.rs:336-347`).
pub(crate) fn store_hidden_from_tools(harness: &str, tool_shell: bool) -> bool {
    tool_shell && harness != "codex"
}

/// Review P2R-2 and P2R-9: what reaches the store with the tool shell in
/// place, said at the start and in `run.start`.
pub(crate) fn store_not_hidden_from(harness: &str) -> Vec<&'static str> {
    let mut v = vec![
        "the harness's own file tools, which run inside it (a read by the harness is not flagged; derm's gate asks for each call that names the store, by the path, the other spellings the harness opens when it is missing, and where its links lead, and does not refuse it; a hard link to a store file or a link swapped between the check and the read is not caught, M-6)",
    ];
    if harness == "codex" {
        v.push("an exec_command call whose `shell` argument names a shell other than bash, which Codex runs as /bin/sh or what PATH gives in this chat's domain (P2R-2)");
        // F-1 (PG-F2, wave A3): each stdio server Codex's listing names
        // starts through the tool shell's prefix; the helper names at the
        // start any it leaves out. Fix round 2 (review RR-2): what the
        // config at the start gives stops the start or the server. Fix round
        // 3 (review RR2-1): the listing is once, at the start, so what holds
        // after it is said as it is.
        v.push("an MCP server Codex starts directly, not by its shell, which derm's listing at the chat's start left out: a line with --ignore-user-config, --worktree or --remote, or a kernel without Landlock's network rights (ABI 4); and a disabled server whose name holds a '.', which no -c pair can name, if it is enabled and Codex starts it later in the chat. What the config at the start gives otherwise stops the start (an enabled stdio server whose name holds a '.', a listing that failed or timed out) or turns the server off (an env name derm cannot check, words it cannot pass). The helper names each at the start (PG-F2). derm lists once, at the start: a server added to or changed in Codex's config after it, which Codex reads again for a new thread (/new, /resume, /fork), a /cd or an MCP reload in an interactive chat, is neither routed nor checked; a command through the tool shell cannot make that change, since the Codex home is out of its reach (N-1), the project's .codex on Codex's folder chain is read-only for the chat's life (RR2-1) and a file there with another name (a hard link, through which a command could still write it) refuses the start (RR3-2), and Codex installs no MCP server a skill declares (features.skill_mcp_dependency_install off, RR3-3), and a project Codex trusts only after the listing starts no stdio server in this chat (R7-F1), but you can, Codex's own apply_patch to its home can (asked by the gate), a command of another chat running in the same folder can (open, low), and so can a .codex on another folder's chain, which Codex reads after /cd, or /resume, /fork or /worktree into another folder; codex exec runs one thread and asks for no reload (read, not run)");
        // N-1 (d) and its review (C-1; section 2, items 3 and 4): what the
        // Codex home's move to `<project>/.codex` leaves open.
        v.push("Codex's own apply_patch writing its home ($CODEX_HOME: config.toml, .env, hooks.json), which runs in this chat's domain; derm's gate asks for it, by the path the patch names and where its links lead, and does not refuse it; a link swapped between the gate's check and Codex's write is not caught (N-1, gate ask only; the swap open, low)");
        v.push("a project AGENTS.md that is a link into the store, which Codex reads itself into the model's context (N-1, open)");
        v.push("a hook the person trusted in a project's .codex whose command runs a script a command can rewrite: it keeps its trust, and runs as /bin/bash in this chat's domain when the turn has no shell (N-1, open)");
    }
    if harness == "pi" {
        // Call F-5 (a′): commands through the tool shell cannot write the
        // folder (P2R-4's rest); Pi's own write and edit tools take any
        // absolute path (Pi 1.6.0 `core/tools/write.js:31`,
        // `core/tools/path-utils.js:38-44`) and run inside Pi, so they can.
        v.push("Pi itself after its own write and edit tools rewrite its per-chat agent folder (pi-chats/<chat>: settings.json's shellPath, or an extension), which Pi reads again on /reload, /new, /resume or /fork; commands through the tool shell cannot write that folder (F-5); derm's gate asks for each such write (M-6)");
    }
    v
}

/// Review P2R-4: a Pi account chat gets `--no-approve`, so Pi reads none of
/// the project's own files (its `.pi/settings.json` could name another
/// `shellPath`, its `.pi/extensions` run code); `-a` or `--approve` on its
/// line is refused. Pi 1.6.0 reads the flag's override before the trust
/// store (`main.js:653-658`), so a trust.json written later does not undo
/// it. 0.2.1, review round 4, L-8: with or without the tool shell; with no
/// mount layer Pi would otherwise ask the person to trust what a chat
/// planted, and run it in its own domain (`core/project-trust.js:50-56`).
pub(crate) fn pi_trust_args(args: &[String]) -> Result<Option<&'static str>, String> {
    if let Some(a) = args.iter().find(|a| *a == "-a" || *a == "--approve") {
        return Err(format!(
            "{a} would have Pi read this project's own .pi/settings.json, whose shellPath could run Pi's commands outside derm's tool shell, where its sign-in store is in reach; derm runs Pi account chats with --no-approve, so leave {a} out"
        ));
    }
    Ok(Some("--no-approve"))
}

/// The flag an account chat with no derm gate needs, on that chat's own
/// command line and nowhere else (Tony's calls 6a and C33 (a)).
pub(crate) const UNGATED_FLAG: &str = "--ungated";

/// Tony's call 6a (review PI-S5): a Pi chat on an agent account with no
/// root-owned copy of derm's Pi package runs with no derm gate, so it is
/// refused by default, naming the install line; `--ungated` runs it as
/// before, and `run.start` says so. `Ok(true)`: gated; `Ok(false)`: ungated
/// by the flag.
pub(crate) fn pi_gate_decision(package: Option<&str>, ungated: bool) -> Result<bool, String> {
    match (package, ungated) {
        (Some(_), _) => Ok(true),
        (None, true) => Ok(false),
        (None, false) => Err(format!(
            "a Pi chat on an agent account runs only with derm's gate, from a root-owned copy of derm's Pi package at {pkg}, and there is none; install it (sudo install -d -o root -g root -m 0755 {pkg} && sudo cp -r <derm>/packages/derm-pi/. {pkg}/), or start the chat with {UNGATED_FLAG} to run it with no derm gate, which run.start records",
            pkg = super::project::PI_PACKAGE
        )),
    }
}

/// The Pi an agent account runs, by the `package.json` of the install its
/// program sits in (`dist/cli.js` two folders down), at least 1.5.1.
pub(crate) fn pi_floor(program_real: &Path) -> Result<String, String> {
    const NAME: &str = "@earendil-works/pi-coding-agent";
    let fix =
        "install Pi 1.6.0 as root (sudo npm install -g @earendil-works/pi-coding-agent@1.6.0)";
    for dir in program_real.ancestors().skip(1).take(4) {
        let Ok(text) = std::fs::read_to_string(dir.join("package.json")) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if v.get("name").and_then(Value::as_str) != Some(NAME) {
            continue;
        }
        let version = v.get("version").and_then(Value::as_str).unwrap_or("");
        let parts: Vec<u64> = version
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse().unwrap_or(0))
            .collect();
        let at_least = parts.len() == 3 && (parts[0], parts[1], parts[2]) >= (1, 5, 1);
        return if at_least {
            Ok(version.to_string())
        } else {
            Err(format!(
                "Pi {version} on an agent account: below 1.5.1 Pi locks the sign-in link, not the file, so two projects can lose a sign-in write; {fix}"
            ))
        };
    }
    Err(format!(
        "{} is not in a Pi install derm can read the version of; {fix}",
        program_real.display()
    ))
}

/// Case 283: a renewal inside an agent account's chat. The account reaches
/// loopback only (lane L2's table), so a harness renewing its sign-in in a
/// chat had no way to its sign-in host. A chat with no other proxy gets its
/// own sign-in tunnel (`agents::tunnel`, the login's), which admits only the
/// harness's sign-in hosts on 443 (`run/harness.rs` `sign_in_hosts`:
/// `platform.claude.com` for Claude Code, `auth.openai.com` for Codex),
/// passes TLS through unread, and takes only this chat's own proxy
/// credential, minted per chat and handed over in the environment only. A
/// brokered chat already has derm-egress as its proxy, which passes the same
/// hosts through unread (`broker::account_egress`), so it gets none.
pub(crate) struct SignInRoute {
    pub tunnel: crate::agents::tunnel::Tunnel,
    /// The proxy variables, the URL with its credential: a secret.
    pub env: Vec<(String, String)>,
    pub hosts: Vec<String>,
}

pub(crate) fn sign_in_route(
    harness: &str,
    env_set: &[(String, String)],
    person_env: &dyn Fn(&str) -> Option<String>,
    record: Option<crate::agents::tunnel::Recorder>,
    renewal: Option<crate::agents::tunnel::RenewalGate>,
) -> Result<Option<SignInRoute>, String> {
    // BT-13 (Tony's call 34): an account chat's route admits Codex's
    // ChatGPT backend too.
    let hosts = super::super::harness::account_sign_in_hosts(harness);
    let proxied = env_set
        .iter()
        .any(|(k, v)| matches!(k.as_str(), "HTTPS_PROXY" | "https_proxy") && !v.is_empty());
    if hosts.is_empty() || proxied {
        return Ok(None);
    }
    let names: Vec<&str> = hosts
        .iter()
        .filter_map(|h| h.strip_suffix(":443"))
        .collect();
    // The person's own http:// proxy, as the login's tunnel follows it.
    let upstream = crate::agents::tunnel::upstream_from(person_env).unwrap_or(None);
    let tunnel = crate::agents::tunnel::Tunnel::start_with(&names, upstream, record, renewal)
        .map_err(|e| format!("the chat's sign-in tunnel did not open: {e}"))?;
    let url = tunnel.url();
    let loopback = "localhost,127.0.0.1,::1".to_string();
    Ok(Some(SignInRoute {
        tunnel,
        env: vec![
            ("HTTPS_PROXY".into(), url.clone()),
            ("https_proxy".into(), url),
            ("NO_PROXY".into(), loopback.clone()),
            ("no_proxy".into(), loopback),
        ],
        hosts: names.iter().map(|h| format!("{h}:443")).collect(),
    }))
}

/// The chat's sign-in tunnel, kept for the life of `derm run` (its threads
/// serve until the process ends).
static SIGN_IN_ROUTE: std::sync::Mutex<Option<crate::agents::tunnel::Tunnel>> =
    std::sync::Mutex::new(None);

/// At the chat's end, what its sign-in tunnel refused or could not reach,
/// once each, and how many connections it turned away for want of room
/// (review R7: the records hold each connection; this is the line a person
/// at the terminal sees).
pub(crate) fn finish_sign_in_route() {
    let Ok(mut slot) = SIGN_IN_ROUTE.lock() else {
        return;
    };
    let Some(t) = slot.take() else {
        return;
    };
    for line in sign_in_route_lines(&t.refused(), &t.failed(), t.over_cap()) {
        eprintln!("{line}");
    }
}

pub(crate) fn sign_in_route_lines(
    refused: &[String],
    failed: &[String],
    over_cap: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    if !refused.is_empty() {
        out.push(format!(
            "derm run: the chat's sign-in tunnel refused: {}",
            refused.join("; ")
        ));
    }
    if !failed.is_empty() {
        out.push(format!(
            "derm run: the chat's sign-in tunnel could not reach: {}",
            failed.join("; ")
        ));
    }
    if over_cap > 0 {
        out.push(format!(
            "derm run: the chat's sign-in tunnel turned away {over_cap} connection(s) over its cap of {}",
            crate::agents::tunnel::MAX_CONNECTIONS
        ));
    }
    out
}

/// Puts derm's gate words before the harness's own (request PA-2): for
/// Codex past a session subcommand, beside the tap's and the export's `-c`
/// pairs, so every `-c` derm adds is on one side of it (case 184).
///
/// Returns where the words after derm's start (F-1 puts its route pairs
/// there).
pub(crate) fn place_gate_args(
    args: &mut Vec<String>,
    words_at: Option<usize>,
    harness: &str,
    gate: &[String],
) -> usize {
    let mut at = words_at.unwrap_or(0).min(args.len());
    if gate.is_empty() {
        return at;
    }
    if harness == "codex"
        && args
            .get(at)
            .is_some_and(|w| super::super::tap::CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()))
    {
        at += 1;
    }
    args.splice(at..at, gate.iter().cloned());
    at + gate.len()
}

/// F-1 (PG-F2): what the helper's inner stage needs to start a Codex
/// chat's stdio MCP servers through the tool shell's prefix. The helper's
/// argv is `<env> <assign>… <program> <args>…` (`rewrite`), an interpreter's
/// words counted with `assign`, so Codex is at `1 + assign`, and derm's pairs
/// end `after_gate` words past it.
pub(crate) fn codex_mcp_for(
    tool_dir: &str,
    assign: usize,
    after_gate: usize,
) -> landlock::codex_mcp::CodexMcp {
    let program = 1 + assign;
    landlock::codex_mcp::CodexMcp {
        prefix: format!("{tool_dir}/{}", landlock::mount::PREFIX),
        program,
        at: program + 1 + after_gate,
        own: vec![project::SERVER.to_string()],
        covered: Vec::new(),
        limit_secs: landlock::codex_mcp::LIMIT_SECS,
    }
}

fn layout_home(account_home: &str, id: &crate::project::ProjectId) -> String {
    format!(
        "{}/{}",
        derm_core::project::layout::project_dir(account_home, id),
        derm_core::project::layout::HOME
    )
}

/// What starts the agent's program besides its own path: nothing for a
/// native program, or for one whose first line names its interpreter by a
/// path, which the kernel starts. For `#!/usr/bin/env <name>` (npm's Pi and
/// Codex) and `#!/usr/bin/env -S <name> <words>`, root's `<name>` by its full
/// path and those words, so the agent's own start looks nothing up on
/// `PATH`. The first 256 bytes are read, what Linux reads of a first line;
/// the file is root's ([`root_install`]). A line derm does not follow is left
/// as it is.
pub(crate) fn interpreter(program: &Path) -> Result<Vec<String>, String> {
    use std::io::Read;
    let mut head = Vec::new();
    std::fs::File::open(program)
        .and_then(|f| f.take(256).read_to_end(&mut head))
        .map_err(|e| format!("{}: {e}", program.display()))?;
    let end = head.iter().position(|b| *b == b'\n');
    let line = match end {
        Some(n) => &head[..n],
        None if head.len() < 256 => &head[..],
        None => &[],
    };
    let words: Vec<&str> = line
        .strip_prefix(b"#!")
        .and_then(|l| std::str::from_utf8(l).ok())
        .map(|l| l.split_ascii_whitespace().collect())
        .unwrap_or_default();
    let asked = match &words[..] {
        ["/usr/bin/env" | "/bin/env", "-S", rest @ ..] => rest,
        ["/usr/bin/env" | "/bin/env", _] => &words[1..],
        _ => &[],
    };
    // Not followed: `env`'s own options and assignments, and its quoting.
    let followed = |name: &str| !name.starts_with('-') && !name.contains(['/', '=']);
    let plain = |w: &&str| !w.contains(['\'', '"', '\\', '$', '#']);
    let Some((name, rest)) = asked
        .split_first()
        .filter(|(n, _)| followed(n) && asked.iter().all(plain))
    else {
        return Ok(Vec::new());
    };
    let real = landlock::mount::program_real(name.as_ref(), project::PATH).ok_or_else(|| {
        format!(
            "{}: its first line asks for {name}, which is not in {}",
            program.display(),
            project::PATH
        )
    })?;
    Ok(std::iter::once(real.to_string_lossy().into_owned())
        .chain(rest.iter().map(|w| w.to_string()))
        .collect())
}

/// `program` on `path` (the project chat's `PATH`): the first folder that
/// holds it, as that path and as its real path, when root owns it and every
/// folder above it and no one else can write them (`trusted_tool`). The
/// harness then runs from a place no chat can change (AI-1).
pub(crate) fn root_install(program: &str, path: &str) -> Result<(String, String), String> {
    for dir in path.split(':').filter(|d| d.starts_with('/')) {
        let cand = format!("{}/{program}", dir.trim_end_matches('/'));
        if std::fs::symlink_metadata(&cand).is_err() {
            continue;
        }
        return match super::trusted_tool(&cand, false) {
            Ok(real) => Ok((cand, real)),
            Err(why) => Err(format!(
                "{why}: a chat on an agent account runs its harness only from a root-owned install; reinstall it as root"
            )),
        };
    }
    Err(format!(
        "{program} is not installed where every agent account runs it ({path}): install it as root, outside any home (for an npm harness: sudo npm install -g <package>), and start the chat again"
    ))
}

/// BT-18 (P box test, medium): the domain's line names abstract sockets and
/// another project's folders, which read as covering a pathname Unix socket
/// there; it does not (run on the box: a chat in one project connected to
/// another project's Claude Code inbox in `run/cc-socks/`, and only Claude
/// Code's own `crossSessionInbound: "refuse"` stopped the message). Said at
/// the start until lane PG's mount layer closes it.
/// Lane PG (P8, P-C8, BT-18): what the start says of pathname sockets, by
/// whether the chat has its mount layer and the kernel's Landlock ABI.
pub(crate) fn sockets_line(layer: bool, abi: i64) -> String {
    if abi >= landlock::RESOLVE_UNIX_ABI {
        return "derm run: this chat reaches pathname Unix sockets only in its own project's folders and its bridge, and those it makes itself (Landlock ABI 9's socket right)".into();
    }
    if layer {
        return format!("derm run: another project's home, temp and runtime folders on this account are not in this chat's view (its mount layer), nor their sockets; a pathname socket the account made elsewhere (another project's working folder) is still reachable and flagged (net.unix): Landlock ABI {abi} has no socket right (ABI 9, Linux 7.1)");
    }
    PATHNAME_SOCKETS_LINE.into()
}

pub(crate) const PATHNAME_SOCKETS_LINE: &str = "derm run: this chat can still connect to a pathname Unix socket in another project's folders of this account (its domain does not cover connect(2) on one, and the files are the account's own); derm flags such a connect (net.unix, outside its project) and does not block it; derm's mount layer (bubblewrap) or Landlock ABI 9 (Linux 7.1) closes it";

/// The npm package `program_real` runs from (BT-15): the nearest folder
/// above it whose parent is a `node_modules` folder, or a scope (`@x`) in
/// one, as `<prefix>/lib/node_modules/<package>` and
/// `<prefix>/lib/node_modules/@scope/<package>` lay out a global install.
/// `None` for a program in no package (Claude Code's native binary).
pub(crate) fn npm_package(program_real: &Path) -> Option<PathBuf> {
    let is = |p: Option<&Path>, n: &str| p.and_then(Path::file_name).is_some_and(|f| f == n);
    for dir in program_real.ancestors().skip(1) {
        let parent = dir.parent();
        if is(parent, "node_modules") {
            return Some(dir.to_path_buf());
        }
        let scoped = parent
            .and_then(Path::file_name)
            .and_then(|f| f.to_str())
            .is_some_and(|f| f.starts_with('@'));
        if scoped && is(parent.and_then(Path::parent), "node_modules") {
            return Some(dir.to_path_buf());
        }
    }
    None
}

/// Every entry under the npm package `root` the `trusted` uid's and closed
/// to group and other writes (BT-15): `sudo npm install -g` keeps each
/// tarball entry's owner (node-tar sets `preserveOwner` when run as root,
/// `lib/unpack.js:177-178`, read on the box), so an entry script of root's
/// can load a dependency file another uid can rewrite. A link is taken as
/// itself, never followed (its target, inside the package, is walked as its
/// own entry); a link's own mode means nothing, its owner does. At most
/// 100,000 entries and 32 levels. The refusal names the fix.
pub(crate) fn closed_package(root: &Path, trusted: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let fix = |p: &Path, why: &str| {
        format!(
            "{} {why}: a harness on an agent account runs only from a package every file of which only root can change; run `sudo chown -R root:root {r} && sudo chmod -R go-w {r}` (npm run as root keeps each tarball's file owners), and start the chat again",
            p.display(),
            r = root.display()
        )
    };
    let mut seen = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in rd {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            seen += 1;
            if seen > 100_000 {
                return Err(format!(
                    "{} holds more than 100,000 entries",
                    root.display()
                ));
            }
            let path = e.path();
            let m =
                std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if m.uid() != trusted {
                return Err(fix(&path, &format!("is uid {}'s, not root's", m.uid())));
            }
            if m.file_type().is_symlink() {
                continue;
            }
            if m.mode() & 0o022 != 0 {
                return Err(fix(&path, "can be written by group or others"));
            }
            if m.is_dir() {
                if depth >= 32 {
                    return Err(format!("{} is more than 32 folders deep", root.display()));
                }
                stack.push((path, depth + 1));
            } else if !m.is_file() {
                return Err(fix(&path, "is not a file or a folder"));
            }
        }
    }
    Ok(())
}

/// R3-3 (P review 3, medium): Codex 0.167.2's npm launcher finds its native
/// binary with `createRequire(import.meta.url).resolve("<platform
/// package>/package.json")` (`bin/codex.js:14, 81-85`), and Node's CommonJS
/// search goes on past the package derm walked: a sibling global package,
/// then `$HOME/.node_modules` and `$HOME/.node_libraries` (Node's
/// `GLOBAL_FOLDERS`); an account's `HOME` is the project home, which the
/// chat writes. Run here: with the nested platform package moved aside, a
/// binary planted in a scratch `HOME/.node_modules` ran in place of Codex.
/// Node searches the package's own `node_modules` before any of those, so
/// an account Codex chat runs only when the platform package and its binary
/// are inside the package [`closed_package`] walked. The launcher's own
/// fallback, `<package>/vendor`, is used only when that search finds
/// nothing, which can no longer reach outside.
pub(crate) fn codex_binary_inside(pkg: &Path) -> Result<(), String> {
    let Some((triple, plat)) = crate::run::codex_platform() else {
        return Err("Codex has no native build for this machine".into());
    };
    let dir = pkg.join("node_modules").join("@openai").join(plat);
    let manifest = dir.join("package.json");
    let exe = dir.join("vendor").join(triple).join("bin").join("codex");
    let plain = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    if plain(&manifest) && plain(&exe) {
        return Ok(());
    }
    Err(format!(
        "{} is not a plain file inside Codex's package: without it Codex's launcher looks for its native binary outside the package derm checked (a sibling package, or the project home's .node_modules, which the chat writes); reinstall Codex as root with its optional packages (`sudo npm install -g @openai/codex`), then run the chown line derm names, and start the chat again",
        manifest.display()
    ))
}

/// N-1 (d), review C-4: the folder Codex's `-C`/`--cd` names on the chat's
/// line, if any (Codex 0.167.2 `utils/cli/src/shared_options.rs:67`, `--cd`,
/// short `-C`), as written: relative to the chat's folder when not
/// absolute. The one Codex uses (fix round 2, review RR-3): the last before
/// `--`, since a subcommand's `-C` wins over the root's
/// (`apply_subcommand_overrides`, `shared_options.rs:205-207`) and one level
/// takes one ("cannot be used multiple times"; V by run); clap reads
/// `-C=DIR` as `DIR` (run). The values of `-c`, `-p` and the feature flags
/// are skipped, as [`crate::run::user::landlock::codex_mcp::scan_line`]
/// reads them.
pub(crate) fn codex_cd(args: &[String]) -> Option<String> {
    let mut cd = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => break,
            "-C" | "--cd" => {
                cd = args.get(i + 1).cloned();
                i += 1;
            }
            "-c" | "--config" | "-p" | "--profile" | "--enable" | "--disable" => i += 1,
            _ => {
                if let Some(v) = a.strip_prefix("--cd=").or_else(|| {
                    a.strip_prefix("-C")
                        .filter(|r| !r.is_empty())
                        .map(|r| r.strip_prefix('=').unwrap_or(r))
                }) {
                    cd = Some(v.to_string());
                }
            }
        }
        i += 1;
    }
    cd
}

/// F-1 fix round 3, review RR2-1: in a Codex chat with the tool shell, the
/// `.codex` of every folder on Codex's folder chain that the chat's tool
/// commands could write in (the chat's folder and Codex's `-C`,
/// `codex_project::config_dirs`) goes into the layer, read-only for the
/// chat's life (`mount::config_args`): Codex reads those project configs
/// again for a new thread, a `/cd` and an MCP reload, after derm's one
/// listing at the start, so a server a command added there would start
/// unrouted. The folders the tool domain writes are the chat's own folders
/// and the project's home, temp and runtime folders, not the sign-in store
/// or the Codex home it loses (`project::tool_cover`). A layer with no tool
/// shell gets nothing: every command there reaches the store anyway, and
/// the start says so.
pub(crate) fn codex_config_cover(
    layer: &mut landlock::mount::Layer,
    cwd: &str,
    codex_args: &[String],
    pc: &project::ProjectChat<'_>,
) -> Result<(), String> {
    if layer.tool_dir().is_none() {
        return Ok(());
    }
    let cwds: Vec<PathBuf> = std::iter::once(PathBuf::from(cwd))
        .chain(codex_cd(codex_args).map(|d| Path::new(cwd).join(d)))
        .collect();
    let hides = project::tool_cover(pc).hides;
    let mut writes: Vec<String> = pc.folders.to_vec();
    writes.extend(project::project_writable(pc));
    writes.retain(|w| !hides.contains(w));
    layer.config_dirs = super::codex_project::config_dirs(&cwds, &writes)?;
    Ok(())
}

/// RR2-1: the start's line for [`codex_config_cover`].
pub(crate) fn codex_config_line(layer: &landlock::mount::Layer) -> Option<String> {
    if layer.config_dirs.is_empty() {
        return None;
    }
    let dirs: Vec<String> = layer
        .config_dirs
        .iter()
        .map(|c| format!("{}/.codex", c.dir.trim_end_matches('/')))
        .collect();
    Some(format!(
        "derm run: Codex's project config on its folder chain is read-only to this chat and its commands until the chat ends, so a command cannot add or change an MCP server that Codex reads again for a new thread or an MCP reload (F-1, RR2-1): {}; a missing one is made empty for the chat and removed at its end, and a file in one with another name (a hard link, through which a command could still write it) refuses the start (RR3-2). Codex reads another folder's chain after /cd, or /resume, /fork or /worktree into another folder; that chain is not kept read-only, and a command of another chat running in the same folder can still write these (open, low)",
        dirs.join(", ")
    ))
}

/// `derm-daemon` beside the helper, when it is a root-owned copy.
fn gateway_daemon(helper: &str) -> Option<String> {
    let dir = Path::new(helper).parent()?;
    super::trusted_tool(&dir.join("derm-daemon").to_string_lossy(), false).ok()
}

/// Why the account cannot run a chat, or `None`.
fn check_account(acct: &Account) -> Option<String> {
    let Some(agent) = anchor::account(&acct.name) else {
        return Some(format!(
            "{} names {}, which is not a user here; re-run the installer, or derm agents add {}",
            accounts::AGENTS,
            acct.name,
            acct.slug()
        ));
    };
    if agent.uid != acct.uid {
        return Some(format!(
            "{} has uid {}, not {} as {} says",
            acct.name,
            agent.uid,
            acct.uid,
            accounts::AGENTS
        ));
    }
    if agent.home.trim_end_matches('/') != acct.home.trim_end_matches('/') {
        return Some(format!(
            "{}'s home is {}, not {} as {} says",
            acct.name,
            agent.home,
            acct.home,
            accounts::AGENTS
        ));
    }
    let primary = anchor::group_name(agent.gid);
    if primary != accounts::GROUP {
        return Some(format!(
            "{}'s primary group is {primary}, not {}: the outbound block matches the socket owner's group (skgid), so it would not apply",
            acct.name,
            accounts::GROUP
        ));
    }
    let Some(owner) = anchor::account_by_uid(super::euid()) else {
        return Some("your own account could not be read".into());
    };
    let Some(groups) = anchor::groups(&agent) else {
        return Some(format!("the groups of {} could not be read", agent.name));
    };
    anchor::refusal(&agent, &groups, &owner)
}

/// The programs and paths of the route.
pub(super) struct Route<'a> {
    pub sudo: &'a str,
    pub env_tool: &'a str,
    pub helper: &'a str,
    pub user: &'a str,
    /// `PATH`, `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR` and the harness's own:
    /// paths only, set by `env` after the helper.
    pub assign: &'a [(String, String)],
    /// What the program's own first line asks `env` for ([`interpreter`]).
    pub interpreter: &'a [String],
    pub program: &'a str,
}

/// `sudo -n -u <user> --preserve-env=<names> -- <helper> landlock --
/// <env> HOME=<...> TMPDIR=<...> XDG_RUNTIME_DIR=<...> PATH=<...>
/// [<interpreter>] <program> <args>`. Secrets go in the environment, names
/// only on argv; the assignments are paths.
pub(super) fn rewrite(launch: &mut Plan, r: &Route, set: &[(String, String)]) {
    let fixes = super::locale_fixes(&|k| std::env::var(k).ok());
    for (k, v) in set.iter().chain(fixes.iter()) {
        launch.env_set.retain(|(n, _)| n != k);
        launch.env_set.push((k.clone(), v.clone()));
    }
    let mut names: Vec<String> = launch
        .env_set
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| super::keep(k))
        .collect();
    names.extend(
        super::TERMINAL
            .iter()
            .filter(|t| std::env::var_os(t).is_some())
            .map(|t| t.to_string()),
    );
    names.sort();
    names.dedup();
    let mut args = vec!["-n".to_string(), "-u".into(), r.user.to_string()];
    if !names.is_empty() {
        args.push(format!("--preserve-env={}", names.join(",")));
    }
    args.extend([
        "--".to_string(),
        r.helper.to_string(),
        landlock::SUBCOMMAND.to_string(),
        "--".to_string(),
        r.env_tool.to_string(),
    ]);
    args.extend(r.assign.iter().map(|(k, v)| format!("{k}={v}")));
    args.extend(r.interpreter.iter().cloned());
    args.push(r.program.to_string());
    args.append(&mut launch.args);
    launch.program = r.sudo.to_string();
    launch.args = args;
}

/// Where root installs derm by hand or by package.
const ROOT_COPIES: &[&str] = &["/usr/local/bin/derm", "/usr/bin/derm"];

/// derm's own binary, from a place only root can change and every user can
/// run: this one, or a root copy with the same bytes (the helper's spec
/// format is this build's).
pub(crate) fn helper_binary() -> Result<String, String> {
    let me = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("derm's own path: {e}"))?;
    let me_s = me.to_string_lossy().into_owned();
    if let Ok(p) = super::trusted_tool(&me_s, false) {
        if everyone_can_run(Path::new(&p)) {
            return Ok(p);
        }
    }
    for c in ROOT_COPIES {
        if let Ok(p) = super::trusted_tool(c, false) {
            if everyone_can_run(Path::new(&p)) && same_bytes(Path::new(&p), &me) {
                return Ok(p);
            }
        }
    }
    Err(format!(
        "a chat on an agent account starts through derm itself, as that account, from a copy only root can change and the same build as this one; none was found. Install it: sudo install -m 0755 {me_s} /usr/local/bin/derm"
    ))
}

fn everyone_can_run(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o005 == 0o005)
        && p.ancestors()
            .skip(1)
            .all(|d| std::fs::metadata(d).is_ok_and(|m| m.permissions().mode() & 0o001 != 0))
}

/// Where derm's Pi package looks for derm, in its order, past the account's
/// own home, where no chat can put one (`packages/derm-pi/src/serve/
/// client.ts`, `installCandidates`).
const PI_LOOKS: &[&str] = &[
    "/home/linuxbrew/.linuxbrew/bin/derm",
    "/usr/local/bin/derm",
    "/usr/bin/derm",
];

/// PC-2: the package takes the first derm it finds and refuses every call
/// when that one is not root's, so the start refuses unless it is root's and
/// the same build as `helper`.
fn pi_finds(looks: &[&str], helper: &str, trusted: &dyn Fn(&str) -> bool) -> Result<(), String> {
    let there = |p: &&&str| std::fs::symlink_metadata(p).is_ok();
    let found = looks.iter().find(there);
    let mut fix = format!("sudo install -m 0755 {helper} /usr/local/bin/derm");
    // Before the last two, /usr/local/bin and /usr/bin: Homebrew's.
    if let Some(p) = found.filter(|p| looks.iter().rev().skip(2).any(|l| l == *p)) {
        fix = format!("remove {p} (Homebrew's: brew uninstall derm), then {fix}");
    }
    let why = match found {
        None => format!("there is none in {}", looks.join(", ")),
        Some(p) if !trusted(p) => format!("{p} comes first and is not root's alone"),
        Some(p) if !same_bytes(Path::new(p), Path::new(helper)) => {
            format!("{p} comes first and is another build")
        }
        Some(_) => return Ok(()),
    };
    Err(format!(
        "derm's Pi package runs the first derm it finds, and {why}, so every call of this chat would be refused or judged by another derm. To fix it: {fix}. Not starting Pi"
    ))
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    let (Ok(fa), Ok(fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    let (Ok(ma), Ok(mb)) = (fa.metadata(), fb.metadata()) else {
        return false;
    };
    if ma.len() != mb.len() {
        return false;
    }
    let (mut ra, mut rb) = (std::io::BufReader::new(fa), std::io::BufReader::new(fb));
    let (mut ba, mut bb) = ([0u8; 64 * 1024], [0u8; 64 * 1024]);
    loop {
        let (Ok(na), Ok(nb)) = (ra.read(&mut ba), rb.read(&mut bb)) else {
            return false;
        };
        if na != nb || ba[..na] != bb[..nb] {
            // Short reads of equal files could differ in size; read again
            // into one buffer at a time would cover it, but both are local
            // regular files read with the same buffer size.
            return false;
        }
        if na == 0 {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PC-2: the first derm there must be root's and this build.
    #[test]
    fn pi_starts_only_when_its_package_finds_this_derm() {
        let d = std::env::temp_dir().join(format!("derm-pifinds-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let at = |n: &str| d.join(n).display().to_string();
        let (helper, first, second) = (at("helper"), at("first"), at("second"));
        std::fs::write(&helper, "one").unwrap();
        let third = at("third");
        let looks = [first.as_str(), second.as_str(), third.as_str()];
        let says = |ok: bool| pi_finds(&looks, &helper, &|_| ok).err().unwrap_or_default();
        assert!(says(true).contains("there is none in"));
        std::fs::write(&second, "one").unwrap();
        assert_eq!(says(true), "");
        assert!(says(false).contains("not root's"));
        std::fs::write(&first, "two").unwrap();
        assert!(says(true).contains("first comes first and is another build"));
        // J-3: a derm before /usr/local/bin has to go; installing there
        // does not put this one first.
        assert!(
            says(true).contains(&format!("remove {first}")),
            "{}",
            says(true)
        );
        assert!(says(true).contains("brew uninstall"), "{}", says(true));
        let at_second = pi_finds(&looks[1..], &first, &|_| true).unwrap_err();
        assert!(!at_second.contains("brew"), "{at_second}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// [`super::admit`] at a Landlock ABI on a kernel of that age, and what
    /// it said.
    fn admit(
        abi: i64,
        harness: &str,
        gated: bool,
        off: Option<&str>,
        flag: bool,
        recorded: bool,
        said: &mut Vec<String>,
    ) -> Result<bool, (u8, String)> {
        let kernel = no_account_chats(abi, "6.8.0-90-generic");
        super::admit(kernel, harness, gated, off, flag, recorded, &mut |l| {
            said.push(l.into())
        })
    }

    /// J-1: with no daemon there is no bridge, so the gate would refuse every
    /// call of the chat.
    #[test]
    fn a_gated_account_chat_needs_the_daemon() {
        let said = &mut Vec::new();
        for harness in ["claude-code", "codex", "pi"] {
            let (code, why) = admit(6, harness, true, None, false, false, said).unwrap_err();
            assert_eq!(code, 1, "{why}");
            assert!(why.contains("leave out --no-daemon"), "{why}");
            assert_eq!(admit(6, harness, true, None, false, true, said), Ok(false));
        }
    }

    /// Case 283 (red first): the chat's own sign-in tunnel, by credential,
    /// to its harness's sign-in host only; never `mcp-proxy.anthropic.com`
    /// (Tony's 22 Nov call), never for a chat that has a proxy already.
    #[test]
    fn case_283_an_unbrokered_account_chat_gets_its_own_sign_in_tunnel() {
        use std::io::{Read, Write};
        let none = |_: &str| None;
        let r = sign_in_route("claude-code", &[], &none, None, None)
            .unwrap()
            .expect("a route for Claude Code");
        assert_eq!(r.hosts, ["platform.claude.com:443"]);
        let get = |k: &str| r.env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let url = get("HTTPS_PROXY").unwrap();
        assert_eq!(get("https_proxy").as_deref(), Some(url.as_str()));
        assert!(
            url.starts_with("http://derm:") && url.contains("@127.0.0.1:"),
            "{url}"
        );
        assert_eq!(get("NO_PROXY").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(get("no_proxy").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert!(
            get("HTTP_PROXY").is_none(),
            "plain http (the tap) stays direct"
        );
        let ask = |head: String| {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", r.tunnel.port)).unwrap();
            c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            c.write_all(head.as_bytes()).unwrap();
            let mut b = [0u8; 64];
            let n = c.read(&mut b).unwrap_or(0);
            String::from_utf8_lossy(&b[..n]).into_owned()
        };
        let auth = format!("Proxy-Authorization: {}\r\n", r.tunnel.authorization());
        let got = ask("CONNECT platform.claude.com:443 HTTP/1.1\r\n\r\n".into());
        assert!(got.starts_with("HTTP/1.1 407"), "no credential: {got}");
        let got = ask(format!(
            "CONNECT mcp-proxy.anthropic.com:443 HTTP/1.1\r\n{auth}\r\n"
        ));
        assert!(got.starts_with("HTTP/1.1 403"), "mcp-proxy: {got}");
        let got = ask(format!(
            "CONNECT api.anthropic.com:443 HTTP/1.1\r\n{auth}\r\n"
        ));
        assert!(
            got.starts_with("HTTP/1.1 403"),
            "the model host goes through the tap only: {got}"
        );
        let got = ask(format!(
            "CONNECT platform.claude.com:443 HTTP/1.1\r\n{auth}\r\n"
        ));
        assert!(
            got.starts_with("HTTP/1.1 200") || got.starts_with("HTTP/1.1 502"),
            "admitted (502 where this machine cannot reach it): {got}"
        );
        let c = sign_in_route("codex", &[], &none, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(c.hosts, ["auth.openai.com:443", "chatgpt.com:443"]);
        // A brokered chat (derm-egress is its proxy) and a harness with no
        // sign-in host get none.
        let brokered = vec![(
            "HTTPS_PROXY".to_string(),
            "http://derm:x@127.0.0.1:1".to_string(),
        )];
        assert!(sign_in_route("claude-code", &brokered, &none, None, None)
            .unwrap()
            .is_none());
        assert!(sign_in_route("pi", &[], &none, None, None)
            .unwrap()
            .is_none());
        assert!(sign_in_route("other", &[], &none, None, None)
            .unwrap()
            .is_none());
    }

    /// A sink that keeps what the chat's tunnel posts.
    fn kept() -> (
        crate::agents::tunnel::Recorder,
        std::sync::Arc<std::sync::Mutex<Vec<derm_core::event::Event>>>,
    ) {
        let got: std::sync::Arc<std::sync::Mutex<Vec<derm_core::event::Event>>> =
            std::sync::Arc::default();
        let g = got.clone();
        (
            crate::agents::tunnel::Recorder {
                sink: std::sync::Arc::new(move |e| g.lock().unwrap().extend(e)),
                chat: "c-3b".into(),
                harness: "claude-code".into(),
            },
            got,
        )
    }

    fn wait_for(
        got: &std::sync::Mutex<Vec<derm_core::event::Event>>,
        n: usize,
    ) -> Vec<derm_core::event::Event> {
        let t = std::time::Instant::now();
        loop {
            let e = got.lock().unwrap().clone();
            if e.len() >= n || t.elapsed() > std::time::Duration::from_secs(10) {
                return e;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// The parts of Codex 0.167.2's `read_account` a network route decides,
    /// ported from its source at `rust-v0.167.2` (`ce21072c`; rules 9.12):
    /// `chatgpt_base_url`'s default (`model-provider/src/chatgpt_base_url.rs:
    /// 6`), the backend client's URL (`backend-client/src/client.rs:226-238,
    /// 424-434`: trailing `/` trimmed, `{base}/wham/accounts/check`), the
    /// request through `HTTPS_PROXY` with its user part as Basic credentials
    /// (as the box saw Codex send it, `agents/tunnel.rs` module text), the
    /// response's fields (`backend-client/src/types.rs:130-152`), the account
    /// entry by id (`workspace_routing.rs:456-465`) and `resolve_routing` with
    /// `parse_backend_url` (`:563-617`), for the case this route decides: no
    /// `required_chatgpt_base_url`, and an origin read by plain string parts
    /// rather than the `url` crate (F4R-8). Any failure but a 401 is
    /// `DiscoveryFailed` (`:443-449`), which the TUI takes as fatal at start
    /// (`tui/src/app_server_session.rs:969-979`). What it leaves out (the
    /// auth refresh on a 401, the requirements reload, the cache) no route
    /// decides. The TLS is real: rustls, as Codex's own client, to a server
    /// the test's CA signs for `chatgpt.com`.
    mod codex_read_account {
        use std::io::{Read, Write};
        use std::sync::Arc;

        pub const DEFAULT_CHATGPT_BASE_URL: &str = "https://chatgpt.com/backend-api/";

        /// `workspace_routing.rs:606-617`.
        fn parse_backend_url(value: &str) -> Result<(String, String), String> {
            let rest = value
                .strip_prefix("https://")
                .ok_or("InvalidBackendOrigin")?;
            let host = rest.split('/').next().unwrap_or("");
            if host.is_empty() || host.contains('@') || value.trim() != value {
                return Err("InvalidBackendOrigin".into());
            }
            Ok((format!("https://{host}"), rest[host.len()..].to_string()))
        }

        /// `workspace_routing.rs:563-604`, with no required base URL: the
        /// origin it routes to.
        fn resolve_routing(
            entry: &serde_json::Value,
            effective_base_url: &str,
        ) -> Result<String, String> {
            let backend = entry["workspace_backend_origin"]
                .as_str()
                .ok_or("MissingBackendOrigin")?;
            match entry["account_routing_override"].as_str() {
                Some("NO_CONSTRAINT" | "us" | "us_cr") => {}
                _ => return Err("InvalidRoutingOverride".into()),
            }
            if backend == "NO_CONSTRAINT" {
                return Ok(parse_backend_url(effective_base_url)?.0);
            }
            let (origin, path) = parse_backend_url(backend)?;
            if !(path.is_empty() || path == "/") {
                return Err("BackendIsNotOrigin".into());
            }
            Ok(origin)
        }

        /// `read_account` for a ChatGPT sign-in of `account_id`, through
        /// `https_proxy` (with its credential in the user part, as derm sets
        /// it, sent as Basic credentials as a proxy client derives them),
        /// trusting `root` for the backend. The routed origin, or the error
        /// Codex would return.
        pub fn read_account(
            https_proxy: &str,
            root: &rustls::pki_types::CertificateDer<'static>,
            account_id: &str,
        ) -> Result<String, String> {
            use base64::Engine;
            let mut base = DEFAULT_CHATGPT_BASE_URL.to_string();
            while base.ends_with('/') {
                base.pop();
            }
            let url = format!("{base}/wham/accounts/check");
            let rest = url.strip_prefix("https://").unwrap();
            let host = rest.split('/').next().unwrap().to_string();
            let path = &rest[host.len()..];
            let proxy = https_proxy
                .strip_prefix("http://")
                .ok_or("not an http proxy")?
                .trim_end_matches('/');
            let (user, addr) = proxy
                .rsplit_once('@')
                .ok_or("no credential in the proxy URL")?;
            let authorization = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(user.as_bytes())
            );
            let mut tcp = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .ok();
            write!(
                tcp,
                "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: {authorization}\r\n\r\n"
            )
            .map_err(|e| e.to_string())?;
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tcp.read(&mut b).map_err(|e| e.to_string())? == 0 {
                    break;
                }
                head.push(b[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            if !head.starts_with("HTTP/1.1 200") {
                return Err(format!(
                    "DiscoveryFailed (the proxy answered {:?})",
                    head.lines().next().unwrap_or("")
                ));
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.clone()).map_err(|e| e.to_string())?;
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
            let conn =
                rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            write!(
                tls,
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: codex-cli\r\nAuthorization: Bearer stand-in\r\nChatGPT-Account-Id: {account_id}\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| format!("DiscoveryFailed ({e})"))?;
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp);
            let resp = String::from_utf8_lossy(&resp).into_owned();
            let (status, body) = resp
                .split_once("\r\n\r\n")
                .ok_or("DiscoveryFailed (no response)")?;
            if status.starts_with("HTTP/1.1 401") {
                return Err("DiscoveryUnauthorized".into());
            }
            if !status.starts_with("HTTP/1.1 200") {
                return Err(format!("DiscoveryFailed ({status})"));
            }
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|_| "Invalid accounts response.")?;
            let mut entries = v["accounts"]
                .as_array()
                .ok_or("Invalid accounts response.")?
                .iter()
                .filter(|a| a["id"] == account_id);
            let entry = entries.next().ok_or("MissingWorkspace")?;
            if entries.next().is_some() {
                return Err("DuplicateWorkspace".into());
            }
            resolve_routing(entry, DEFAULT_CHATGPT_BASE_URL)
        }
    }

    /// BT-13 (P box test, high; Tony's call 34, route (a); red first): an
    /// account Codex chat with a ChatGPT sign-in exited at start, since
    /// Codex's `account/read` fetches its workspace from `chatgpt.com`
    /// through the chat's sign-in tunnel, which admitted only
    /// `auth.openai.com`. Through a Codex chat's own route, with a stand-in
    /// of the person's proxy and of the backend behind it (its answer from
    /// Codex's own test, `app-server/tests/suite/v2/workspace_routing.rs:
    /// 240-243`), the stand-in `read_account` gets its workspace's origin,
    /// the TLS passes the tunnel unread, and the connection is recorded.
    #[test]
    fn bt_13_an_account_codex_chats_read_account_reaches_its_chatgpt_workspace() {
        use std::io::{Read, Write};
        use std::sync::Arc;
        #[derive(Debug)]
        struct Leaf(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Leaf {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let ca = derm_egress::ca::Ca::generate().unwrap();
        let leaf = ca.leaf("chatgpt.com").unwrap();
        let server = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Leaf(leaf))),
        );
        // The person's own proxy (the tunnel goes on through it, as the
        // login's does), with the backend behind its CONNECT.
        let px = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let px_addr = px.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for c in px.incoming().flatten() {
                let (server, seen2) = (server.clone(), seen2.clone());
                std::thread::spawn(move || {
                    let mut c = c;
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                        head.push(b[0]);
                    }
                    let first = String::from_utf8_lossy(&head)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if first != "CONNECT chatgpt.com:443 HTTP/1.1" {
                        let _ = c.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                        return;
                    }
                    c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                    let conn = rustls::ServerConnection::new(server).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, c);
                    let mut req = Vec::new();
                    while !req.ends_with(b"\r\n\r\n") && tls.read(&mut b).unwrap_or(0) == 1 {
                        req.push(b[0]);
                    }
                    let req = String::from_utf8_lossy(&req).into_owned();
                    seen2
                        .lock()
                        .unwrap()
                        .push(req.lines().next().unwrap_or("").to_string());
                    let body = r#"{"accounts": [{"id": "selected", "workspace_backend_origin": "https://chatgpt.com", "account_routing_override": "NO_CONSTRAINT"}]}"#;
                    let _ = write!(
                        tls,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        let person = move |k: &str| (k == "https_proxy").then(|| format!("http://{px_addr}"));
        let (mut rec, got) = kept();
        rec.harness = "codex".into();
        let r = sign_in_route("codex", &[], &person, Some(rec), None)
            .unwrap()
            .expect("a route for Codex");
        let proxy = &r.env.iter().find(|(k, _)| k == "HTTPS_PROXY").unwrap().1;
        assert!(proxy.contains('@'), "the chat's credential is in the URL");
        let routed = codex_read_account::read_account(proxy, ca.cert_der(), "selected");
        assert_eq!(
            routed.as_deref(),
            Ok("https://chatgpt.com"),
            "Codex's account/read"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            ["GET /backend-api/wham/accounts/check HTTP/1.1"],
            "the request reached the backend, unread by the tunnel"
        );
        let e = wait_for(&got, 1);
        let x = e
            .iter()
            .find(|x| x.detail["connectHost"] == "chatgpt.com")
            .unwrap_or_else(|| panic!("{e:?}"));
        assert_eq!(x.kind, "signin.connect");
        assert_eq!(x.detail["verdict"], "admitted", "{}", x.detail);
        assert_eq!(x.detail["sni"], "chatgpt.com", "{}", x.detail);
        assert!(x.detail["bytesDown"].as_u64().unwrap() > 0, "{}", x.detail);
        // The start line says what passes the tap unread.
        let line = crate::run::harness::unread_backend_line(
            "codex",
            "this chat's tunnel",
            "signin.connect",
        )
        .unwrap();
        assert!(
            line.contains("chatgpt.com") && line.contains("passes the tap unread"),
            "{line}"
        );
        assert!(crate::run::harness::unread_backend_line("claude-code", "x", "y").is_none());
        // A Claude Code chat's route still refuses it.
        let c = sign_in_route("claude-code", &[], &person, None, None)
            .unwrap()
            .unwrap();
        assert!(!c.hosts.iter().any(|h| h == "chatgpt.com:443"));
    }

    /// Tony's call 3b and review R7 (red first): the chat's sign-in tunnel
    /// posts one `signin.connect` per connection, as source `run`, naming the
    /// target, admitted or refused, the server name and the bytes, never the
    /// credential. Review R3 through the tunnel: plain bytes and a hello for
    /// another server are refused there too.
    #[test]
    fn call_3b_the_chats_sign_in_tunnel_records_each_connection() {
        use std::io::{Read, Write};
        let none = |_: &str| None;
        let (rec, got) = kept();
        let r = sign_in_route("claude-code", &[], &none, Some(rec), None)
            .unwrap()
            .expect("a route for Claude Code");
        let auth = format!("Proxy-Authorization: {}\r\n", r.tunnel.authorization());
        let ask = |head: String, then: &[u8]| {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", r.tunnel.port)).unwrap();
            c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            c.write_all(head.as_bytes()).unwrap();
            c.write_all(then).unwrap();
            let mut b = Vec::new();
            let _ = c.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        };
        let out = ask(
            format!("CONNECT mcp-proxy.anthropic.com:443 HTTP/1.1\r\n{auth}\r\n"),
            b"",
        );
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        // Admitted by name; this machine may not reach it (502, failed).
        let _ = ask(
            format!("CONNECT platform.claude.com:443 HTTP/1.1\r\n{auth}\r\n"),
            b"GET / HTTP/1.1\r\n\r\n",
        );
        let _ = ask(
            format!("CONNECT platform.claude.com:443 HTTP/1.1\r\n{auth}\r\n"),
            &derm_egress::hello::client_hello_for(Some("other-tenant.example")),
        );
        let e = wait_for(&got, 3);
        assert_eq!(e.len(), 3, "{e:?}");
        let text = serde_json::to_string(&e).unwrap();
        let cred = r.tunnel.authorization();
        let secret = cred.trim_start_matches("Basic ");
        assert!(!text.contains(secret), "a record holds the credential");
        for x in &e {
            assert_eq!(x.kind, "signin.connect");
            assert_eq!(x.source, derm_core::event::Source::Run);
            assert_eq!(x.chat_id, "c-3b");
            for k in [
                "connectHost",
                "port",
                "verdict",
                "bytesUp",
                "bytesDown",
                "startedAt",
                "endedAt",
            ] {
                assert!(x.detail.get(k).is_some(), "{k}: {}", x.detail);
            }
        }
        let mcp = e
            .iter()
            .find(|x| x.detail["connectHost"] == "mcp-proxy.anthropic.com")
            .unwrap();
        assert_eq!(mcp.detail["verdict"], "refused", "{}", mcp.detail);
        let claude: Vec<_> = e
            .iter()
            .filter(|x| x.detail["connectHost"] == "platform.claude.com")
            .collect();
        assert_eq!(claude.len(), 2);
        for x in claude {
            // Unreachable here: failed. Reachable: refused for its first
            // flight (plain bytes, or another server's name).
            let v = x.detail["verdict"].as_str().unwrap();
            assert!(v == "refused" || v == "failed", "{}", x.detail);
            if v == "refused" {
                let why = x.detail["reason"].as_str().unwrap();
                assert!(
                    why == "the tunnel does not carry TLS"
                        || why == "the TLS server name is not the tunnel's host",
                    "{why}"
                );
            }
            assert_eq!(x.detail["bytesUp"], 0, "{}", x.detail);
        }
    }

    /// Review R6 (red first): the tunnel holds at most its cap, and a
    /// connection over it is refused and recorded, never a new thread.
    #[test]
    fn r6_the_chats_sign_in_tunnel_holds_at_most_its_cap() {
        use std::io::Read;
        let none = |_: &str| None;
        let (rec, got) = kept();
        let r = sign_in_route("claude-code", &[], &none, Some(rec), None)
            .unwrap()
            .unwrap();
        // Hold the cap's worth of connections open with half a head.
        let cap = crate::agents::tunnel::MAX_CONNECTIONS;
        let mut held = Vec::new();
        for _ in 0..cap {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", r.tunnel.port)).unwrap();
            std::io::Write::write_all(&mut c, b"CONNECT ").unwrap();
            held.push(c);
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut c = std::net::TcpStream::connect(("127.0.0.1", r.tunnel.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut b = String::new();
        let _ = c.read_to_string(&mut b);
        assert!(b.starts_with("HTTP/1.1 503"), "{b:?}");
        assert_eq!(r.tunnel.over_cap(), 1);
        let e = wait_for(&got, 1);
        assert!(
            e.iter()
                .any(|x| x.detail["reason"] == crate::agents::tunnel::OVER_CAP),
            "{e:?}"
        );
        drop(held);
    }

    /// Tony's call 1a, not built: the start says the store is readable by
    /// the chat's commands, and why, per harness.
    #[test]
    fn call_1a_the_start_says_the_store_is_not_hidden_from_the_chats_commands() {
        let c = store_line("claude-code", "/var/lib/derm/agents/box").unwrap();
        assert!(
            c.contains("/var/lib/derm/agents/box/signin/claude-code") && c.contains("mount layer"),
            "{c}"
        );
        let p = store_line("pi", "/var/lib/derm/agents/box").unwrap();
        assert!(
            p.contains("no sandbox of its own") && p.contains("signin.read"),
            "{p}"
        );
        assert!(store_line("codex", "/a").unwrap().contains("mount layer"));
        assert_eq!(store_line("other", "/a"), None);
    }

    /// Lane PG, call 1a: with the tool shell in place the start says the
    /// store is the harness's alone, for the two harnesses it takes.
    #[test]
    fn call_1a_with_the_tool_shell_the_start_says_the_store_is_the_harnesss_alone() {
        // Request PG-4 (P2 integration): Pi's too.
        for h in ["claude-code", "codex", "pi"] {
            let l = store_line_with(h, "/var/lib/derm/agents/box", true).unwrap();
            assert!(l.contains("tool shell") && l.contains("signin.read"), "{l}");
            assert!(!l.contains("readable by every command"), "{l}");
        }
    }

    /// Review P2R-2 and P2R-9 (red first): the start names what the tool
    /// shell does not cover. Codex's exec_command takes a model-chosen
    /// `shell` (`shell_spec.rs:62-67` at 0.167.2) that Codex resolves by
    /// name, falling to `/bin/sh` for any name it does not know
    /// (`shell_detect.rs:39-58, 328-346`), and derm's hook sees only the
    /// command (`exec_command.rs:336-347`); so Codex's record says the
    /// store is not hidden from its tools, and every harness's line names
    /// its in-process file tools.
    #[test]
    fn p2r_2_the_start_names_what_the_tool_shell_does_not_cover() {
        let c = store_line_with("codex", "/var/lib/derm/agents/box", true).unwrap();
        assert!(
            c.contains("`shell`") && c.contains("/bin/sh") && c.contains("MCP server"),
            "{c}"
        );
        assert!(!c.contains("alone"), "{c}");
        assert!(!store_hidden_from_tools("codex", true));
        for h in ["claude-code", "pi"] {
            assert!(store_hidden_from_tools(h, true), "{h}");
            assert!(!store_hidden_from_tools(h, false), "{h}");
            let l = store_line_with(h, "/var/lib/derm/agents/box", true).unwrap();
            assert!(l.contains("file tools"), "{l}");
            assert!(!l.contains("alone"), "{l}");
        }
        // N-1 (d) (changed, not weakened: two lines more, each named below).
        assert_eq!(store_not_hidden_from("codex").len(), 6);
        assert!(store_not_hidden_from("pi")[1].contains("/reload"));
    }

    /// N-1 (d), its review's C-1 and section 2 (red first): the start names
    /// what the Codex home's move leaves open for Codex, beside P2R-2 and
    /// PG-F2 (F-1, not built): Codex's own `apply_patch` writing its home,
    /// which the gate asks for and does not refuse; a project `AGENTS.md`
    /// that is a link into the store, which Codex reads itself; and a hook
    /// the person trusted whose script a command can rewrite.
    #[test]
    fn n1_the_start_names_what_the_codex_homes_move_leaves_open() {
        let v = store_not_hidden_from("codex");
        let has = |what: &str| v.iter().any(|l| l.contains(what));
        assert!(
            has("apply_patch") && has("CODEX_HOME") && has("asks"),
            "{v:?}"
        );
        // N-1 fix round 1, review R-1 fixes 6 and 7: the ask follows links,
        // and a link swapped after the check is named.
        assert!(has("where its links lead") && has("swapped"), "{v:?}");
        assert!(has("AGENTS.md") && has("link"), "{v:?}");
        assert!(has("hook") && has("trusted"), "{v:?}");
        assert!(has("PG-F2") && has("P2R-2"), "{v:?}");
        for h in ["claude-code", "pi"] {
            assert!(
                !store_not_hidden_from(h)
                    .iter()
                    .any(|l| l.contains("CODEX_HOME")),
                "{h}"
            );
        }
        assert!(!store_hidden_from_tools("codex", true));
    }

    /// F-1 (PG-F2), red first: the start keeps naming PG-F2, now only for
    /// the stdio servers derm's listing leaves out, and says why one is.
    #[test]
    fn f1_the_start_names_pg_f2_only_for_servers_the_listing_left_out() {
        let v = store_not_hidden_from("codex");
        let l = v.iter().find(|l| l.contains("PG-F2")).expect("PG-F2 named");
        for what in [
            "left out",
            // Fix round 3, review RR2-2: the refusal is for a '.' only
            // ("holds a '.'" below), not for every name that is not a bare
            // TOML key.
            "timed out",
            "--ignore-user-config, --worktree or --remote",
            "ABI 4",
            "names each",
            // Fix round 2, review RR-2.
            "stops the start",
            "turns the server off",
            // Fix round 3, review RR2-1: what holds after the start.
            "holds a '.'",
            "derm lists once, at the start",
            "neither routed nor checked",
            "/new, /resume, /fork",
            "MCP reload",
            "read-only for the chat's life",
            "/cd",
            "/worktree",
            "codex exec runs one thread",
            "another chat running in the same folder",
            // Fix round 4, reviews RR3-2 and RR3-3: the two routes the
            // round 3 text left out, now closed, and how.
            "hard link",
            "refuses the start",
            "skill",
            "features.skill_mcp_dependency_install",
        ] {
            assert!(l.contains(what), "{what}: {l}");
        }
        // Review RR2-1: the round 2 text claimed more than the code does.
        assert!(!l.contains("never one a config chooses"), "{l}");
    }

    /// F-1 fix round 4, review RR3-2 (red first): the start's line for the
    /// covered `.codex` folders names each, says a hard-linked file in one
    /// refuses the start, and names what is not covered; none when there is
    /// nothing covered.
    #[test]
    fn rr3_2_the_codex_config_line_names_the_hard_link_refusal() {
        let mut l = landlock::mount::project_layer(
            "/usr/bin/bwrap",
            &landlock::mount::ProjectLayer {
                account_home: "/a",
                project_dir: "/a/projects/0123456789abcdef",
                tool_hides: Vec::new(),
                tool_reads: Vec::new(),
            },
        );
        assert_eq!(codex_config_line(&l), None);
        l.config_dirs = vec![landlock::mount::ConfigDir {
            base: "/w".into(),
            dir: "/w/c".into(),
        }];
        let line = codex_config_line(&l).expect("a line");
        for what in [
            "/w/c/.codex",
            "read-only",
            "hard link",
            "refuses the start",
            "/cd",
            "another chat running in the same folder",
        ] {
            assert!(line.contains(what), "{what}: {line}");
        }
    }

    /// Call F-5 (a′) (red first): Pi's per-chat agent folder is out of the
    /// tool domain, so the start no longer says a command can rewrite it.
    /// What still can is Pi's own write and edit tools, which run inside Pi
    /// and take any absolute path (Pi 1.6.0 `core/tools/write.js:31`,
    /// `resolveToCwd`, "Handles ~ expansion and absolute paths",
    /// `core/tools/path-utils.js:38-44`), so the line names them instead.
    #[test]
    fn f5_the_start_names_pis_own_file_tools_not_its_commands_for_its_agent_folder() {
        let v = store_not_hidden_from("pi");
        let l = v
            .iter()
            .find(|l| l.contains("agent folder"))
            .expect("the agent folder's line");
        assert!(!l.contains("after a command rewrites"), "{l}");
        assert!(
            l.contains("write and edit tools") && l.contains("pi-chats") && l.contains("/reload"),
            "{l}"
        );
        assert!(l.contains("tool shell cannot"), "{l}");
    }

    /// Lane PG, P-C8 and BT-18: the start's socket line follows the layer
    /// and the kernel's ABI.
    #[test]
    fn p_c8_the_start_says_which_socket_cover_the_chat_has() {
        assert!(sockets_line(false, 8).contains("does not block it"));
        let l = sockets_line(true, 8);
        assert!(
            l.contains("not in this chat's view") && l.contains("ABI 8"),
            "{l}"
        );
        let n = sockets_line(true, 9);
        assert!(
            n.contains("ABI 9") && n.contains("only in its own project"),
            "{n}"
        );
        assert_eq!(sockets_line(false, 9), n);
    }

    /// Review P2R-4 (red first): with the tool shell, a Pi chat runs with
    /// `--no-approve`, which ignores the project's own files whatever
    /// trust.json says (Pi 1.6.0 `cli/args.js:229-234`, `main.js:653-658`:
    /// the override is read before the trust store), and `-a` is refused.
    #[test]
    fn p2r_4_a_pi_chat_with_the_tool_shell_ignores_the_projects_own_files() {
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pi_trust_args(&w(&["-p", "hi"])), Ok(Some("--no-approve")));
        for a in ["-a", "--approve"] {
            let e = pi_trust_args(&w(&["--model", "x", a])).unwrap_err();
            assert!(e.contains(a) && e.contains("--no-approve"), "{e}");
        }
    }

    /// 0.2.1, review round 4, L-8 (red first): with no mount layer a Pi
    /// account chat used to run without `--no-approve`, so Pi 1.6.0 asked the
    /// person whether to trust the project's `.pi/settings.json` and
    /// `.pi/extensions` (`core/trust-manager.js:8-16`,
    /// `core/project-trust.js:50-56`), which a chat can plant; a yes ran that
    /// code in Pi's own domain, where its store is readable. Every Pi
    /// account chat now gets `--no-approve`, and `-a` is refused, layer or
    /// not. Red on `41aa5e6e`: with no tool shell it got nothing.
    #[test]
    fn v021_l8_a_pi_account_chat_with_no_tool_shell_ignores_the_projects_own_files() {
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pi_trust_args(&w(&["-p", "hi"])), Ok(Some("--no-approve")));
        for a in ["-a", "--approve"] {
            let e = pi_trust_args(&w(&["--model", "x", a])).unwrap_err();
            assert!(e.contains(a) && e.contains("--no-approve"), "{e}");
        }
    }

    /// Tony's call 6a (red first).
    #[test]
    fn call_6a_a_pi_account_chat_without_derms_package_is_refused_unless_ungated() {
        assert_eq!(
            pi_gate_decision(Some("/usr/local/lib/derm/derm-pi"), false),
            Ok(true)
        );
        assert_eq!(
            pi_gate_decision(Some("/usr/local/lib/derm/derm-pi"), true),
            Ok(true)
        );
        let e = pi_gate_decision(None, false).unwrap_err();
        assert!(
            e.contains(super::super::project::PI_PACKAGE)
                && e.contains("sudo")
                && e.contains(UNGATED_FLAG),
            "{e}"
        );
        assert_eq!(pi_gate_decision(None, true), Ok(false));
    }

    #[test]
    fn pb_4_pi_below_1_5_1_is_refused_on_an_agent_account() {
        let t = std::env::temp_dir().join(format!("pb4-{}", std::process::id()));
        let cli = t.join("dist/cli.js");
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::write(&cli, "").unwrap();
        let pkg = |v: &str| {
            std::fs::write(
                t.join("package.json"),
                format!(r#"{{"name":"@earendil-works/pi-coding-agent","version":"{v}"}}"#),
            )
            .unwrap()
        };
        for (v, ok) in [
            ("1.4.0", false),
            ("1.5.0", false),
            ("1.5.1", true),
            ("1.6.0", true),
            ("2.0.0-rc.1", true),
        ] {
            pkg(v);
            assert_eq!(pi_floor(&cli).is_ok(), ok, "{v}: {:?}", pi_floor(&cli));
        }
        std::fs::write(
            t.join("package.json"),
            r#"{"name":"other","version":"9.9.9"}"#,
        )
        .unwrap();
        assert!(pi_floor(&cli).is_err(), "not Pi's package");
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn pa_2_derms_gate_words_go_before_the_harnesss_own_past_codexs_subcommand() {
        let g = vec!["-c".to_string(), "hooks={}".to_string()];
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // `codex exec <prompt>` with the export's pairs after `exec`.
        let mut a = s(&["exec", "-c", "otel=1", "do it"]);
        place_gate_args(&mut a, Some(0), "codex", &g);
        assert_eq!(a, s(&["exec", "-c", "hooks={}", "-c", "otel=1", "do it"]));
        // The TUI: first.
        let mut a = s(&["fix it"]);
        place_gate_args(&mut a, Some(0), "codex", &g);
        assert_eq!(a, s(&["-c", "hooks={}", "fix it"]));
        // Pi: before its words, no subcommand rule.
        let mut a = s(&["--model", "x"]);
        place_gate_args(&mut a, Some(0), "pi", &["-e".to_string(), "/p".to_string()]);
        assert_eq!(a, s(&["-e", "/p", "--model", "x"]));
        // Nothing to add, nothing moves.
        let mut a = s(&["exec"]);
        place_gate_args(&mut a, Some(0), "codex", &[]);
        assert_eq!(a, s(&["exec"]));
    }

    /// C33 (a) (red first): on an agent account only a harness with derm's
    /// gate starts; a plain command (`derm run -- <cmd>`) has none either.
    #[test]
    fn c33_an_account_chat_with_no_derm_gate_is_refused_unless_ungated() {
        for h in ["opencode", "gemini", "openclaw", "other"] {
            let mut p = Vec::new();
            let (code, why) = admit(7, h, false, None, false, true, &mut p).unwrap_err();
            assert_eq!(code, 1, "{h}");
            for w in ["Claude Code, Codex", "Pi", UNGATED_FLAG] {
                assert!(why.contains(w), "{h}, {w}: {why}");
            }
            assert_eq!(h == "other", why.contains("a plain command"), "{why}");
            assert!(p.is_empty(), "{h}");
            // The flag, on this chat: it starts, and says what is not
            // protected before it does.
            assert_eq!(
                admit(7, h, false, None, true, true, &mut p),
                Ok(true),
                "{h}"
            );
            let said = p.join("\n");
            for w in ["NO DERM GATE", "Not protected", "records none", "sign-in"] {
                assert!(said.contains(w), "{h}, {w}: {said}");
            }
            // Nothing would record it: refused.
            let why = admit(7, h, false, None, true, false, &mut Vec::new())
                .unwrap_err()
                .1;
            assert!(why.contains("run.start"), "{why}");
        }
        // Pi with no root-owned package keeps call 6a's install line.
        let why = admit(7, "pi", false, None, false, true, &mut Vec::new())
            .unwrap_err()
            .1;
        assert!(why.contains(super::super::project::PI_PACKAGE), "{why}");
        let mut p = Vec::new();
        assert!(admit(7, "pi", false, None, true, true, &mut p).unwrap());
        assert!(p.join("\n").contains("Not protected"));
        // A gated chat: nothing new, and the flag takes no gate away.
        for flag in [false, true] {
            let mut p = Vec::new();
            assert!(!admit(7, "codex", true, None, flag, true, &mut p).unwrap());
        }
    }

    /// Finding B of the lane 4 review (G4): Claude Code's Remote Control
    /// words open a driver channel, so on an account they are refused as
    /// C47 refuses Codex's, before a `--` and wherever they stand (2.1.322:
    /// `--remote-control [name]`, `--rc [name]`, and the `remote-control`
    /// subcommand with its alias `rc`).
    #[test]
    fn g4_b_claude_codes_remote_control_words_are_refused_on_an_account() {
        let w = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for line in [
            &["--rc"][..],
            &["--rc", "name"],
            &["--rc=x"],
            &["--remote-control"],
            &["--remote-control=x"],
            &["-p", "hi", "--remote-control", "n"],
            &["remote-control"],
            &["rc", "--name", "x"],
            // Second high finding of the lane 4 review: every word is read.
            &["--append-system-prompt", "--", "--rc"],
            // L-3 of the v6 review: this was in the start list before
            // 7f59005b and was dropped there without a note; it is refused.
            &["--", "--rc"],
        ] {
            let (code, why) = driven_by_program(None, "claude-code", &w(line))
                .err()
                .unwrap_or_else(|| panic!("{line:?} started"));
            assert_eq!(code, 1);
            for word in [
                "Remote Control",
                "not supported on an agent account",
                "in a terminal",
                "not starting",
            ] {
                assert!(why.contains(word), "{word}: {why}");
            }
            // The kernel's refusal is the one given (`admit`).
            assert_eq!(
                driven_by_program(Some("old"), "claude-code", &w(line)),
                Ok(false)
            );
        }
        for line in [
            &["-p", "fix the rc file"][..],
            &["--remote-control-session-name-prefix", "box"],
        ] {
            assert_eq!(
                driven_by_program(None, "claude-code", &w(line)),
                Ok(false),
                "{line:?}"
            );
        }
        // Codex's own `remote-control` is C47's.
        assert!(driven_by_program(None, "pi", &w(&["--rc"])).is_ok());
    }

    /// High finding of the lane 4 review (G3): a caller's `-e` loads after
    /// derm's gate and could answer for it. Refused as Codex's off-words
    /// are; `--ungated` starts it with no derm gate, recorded.
    #[test]
    fn g3_a_callers_pi_extension_is_refused_on_an_account_unless_ungated() {
        let w = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for line in [
            &["-e", "./y.ts"][..],
            &["--extension", "x"],
            &["--extension=x"],
        ] {
            let off = off_words("pi", &w(line)).unwrap_or_else(|| panic!("{line:?} started"));
            let why = ungated_decision("pi", true, Some(&off), false, true).unwrap_err();
            // The coordinator's word of 13 Dec: the refusal says what to do.
            let flag = line[0].split('=').next().unwrap();
            assert!(
                why.contains(&format!("start the Pi chat without {flag}"))
                    && why.contains("--ungated on purpose"),
                "{why}"
            );
            assert!(
                why.contains(UNGATED_FLAG) && why.contains("not starting"),
                "{why}"
            );
            assert_eq!(
                ungated_decision("pi", true, Some(&off), true, true),
                Ok(true)
            );
        }
        assert_eq!(off_words("pi", &w(&["-p", "hi"])), None);
        assert_eq!(off_words("claude-code", &w(&["-e", "x"])), None);
    }

    /// C47 (red first): on an account Codex's words that let another program
    /// drive it are refused wherever they stand, past a `--` too, and the text
    /// says what to do. A prompt that holds one among other words starts. One
    /// driving Claude Code starts with C38 (b)'s line.
    #[test]
    fn c47_codexs_words_for_a_driving_program_are_refused_on_an_account() {
        let by = |kernel: Option<&str>, h: &str, line: &[&str]| {
            let words: Vec<String> = line.iter().map(|w| w.to_string()).collect();
            driven_by_program(kernel, h, &words)
        };
        for word in ["app-server", "exec-server", "remote-control", "mcp-server"] {
            for line in [
                &[word][..],
                &["-m", "x", word, "--listen", "stdio://"],
                &[word, "proxy"],
                &["hi", word],
                &["fix it", "--oss", word],
                &["exec", word],
                &["-m", word],
                &["debug", word],
                &[word, "--", "hi"],
            ] {
                let (code, why) = by(None, "codex", line)
                    .err()
                    .unwrap_or_else(|| panic!("{line:?} started"));
                assert_eq!(code, 1);
                // Changed for Tony's contract change (13 Dec 09:54, point 2):
                // "without an account" is no longer offered as the safe
                // choice; the refusal says what it costs instead (it held
                // "without an account").
                for w in [
                    word,
                    "not supported",
                    "yet",
                    "in a terminal",
                    "Without an account, a program that drives Codex can turn derm's gate off",
                    "save a sign-in that later Codex chats use",
                    ".env",
                    "in quotes with other words",
                ] {
                    assert!(why.contains(w), "{w}: {why}");
                }
                assert!(!why.contains("or without an account"), "{why}");
                // Changed for the lane 4 review's second high finding: a
                // second `--` no longer hides a word, so the refusal does not
                // offer one (it held "after a second --").
                assert!(!why.contains("after a second --"), "{why}");
                assert!(!why.contains(UNGATED_FLAG), "{why}");
                // The kernel's refusal is the one given (`admit`).
                assert_eq!(by(Some("old"), "codex", line), Ok(false));
            }
        }
        for line in [
            &[][..],
            &["fix the app-server tests"],
            &["exec", "--json", "why does remote-control fail?"],
            &["exec", "say", "hi"],
            // (It held `["--", "app-server"]` and `["exec", "--json", "--",
            // "app-server"]`, now refused: every word is read, the lane 4
            // review's second high finding; asserted below.)
            &["-C", "app-server/src", "go"],
            &["resume", "--last"],
        ] {
            assert_eq!(by(None, "codex", line), Ok(false), "{line:?}");
        }
        // L-3 of the v6 review: the moved cases, by their exact refusal.
        for line in [
            &["--", "app-server"][..],
            &["exec", "--json", "--", "app-server"],
        ] {
            assert_eq!(
                by(None, "codex", line),
                Err((1, no_codex_driver("app-server"))),
                "{line:?}"
            );
        }
        // Changed for C48 (Tony, 12 Dec): a driven Claude Code chat is
        // refused on an account (C48; Tony's (b)) (was `Ok(true)`).
        let stream = ["-p", "--input-format", "stream-json"];
        assert!(by(None, "claude-code", &stream).is_err());
        assert_eq!(by(None, "claude-code", &["-p", "app-server"]), Ok(false));
    }

    /// C48 (Tony, 12 Dec): on an account a Claude Code chat a program drives
    /// is refused before anything else is asked, so `--ungated` does not let
    /// it through, as C47 does for Codex. It is refused on an account (C48;
    /// Tony's (b)). The kernel's refusal comes first, as for Codex.
    #[test]
    fn c48_a_driven_claude_code_chat_is_refused_with_or_without_ungated() {
        let words = |l: &[&str]| l.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        for line in [
            &["-p", "--input-format", "stream-json"][..],
            &["--input-format=stream-json", "-p"],
            &["-p", "hi", "--input-format", "stream-json", "--", "x"],
        ] {
            let (code, why) = driven_by_program(None, "claude-code", &words(line)).unwrap_err();
            assert_eq!(code, 1);
            for w in ["Team or Enterprise", "not starting"] {
                assert!(why.contains(w), "{w}: {why}");
            }
            // Tony, 13 Dec 15:48 (G4 v6): the cost of a chat without an
            // account, not "or without an account".
            assert!(!why.contains("or without an account"), "{why}");
            assert!(why.contains("Without an account, a program that drives Claude Code can turn derm's gate off"), "{why}");
            // L-A (Tony's (b)): no "yet" in C48's refusal.
            assert!(
                !why.split(|c: char| !c.is_alphanumeric())
                    .any(|w| w == "yet"),
                "no \"yet\": {why}"
            );
            assert_eq!(
                driven_by_program(Some("old"), "claude-code", &words(line)),
                Ok(false)
            );
        }
        for line in [
            &["-p", "hi"][..],
            &["-p", "stream-json"],
            // (It held `["--", "--input-format", "stream-json"]`, now
            // refused: every word is read, the lane 4 review's second high
            // finding.)
        ] {
            assert_eq!(
                driven_by_program(None, "claude-code", &words(line)),
                Ok(false),
                "{line:?}"
            );
        }
    }

    /// Review L-2 of d96c0990: the line a driven account chat would print
    /// if it started says where its gate comes from, not that the program
    /// can turn it off. With C47 and C48 none starts on an account (G4
    /// under Tony's (b)).
    #[test]
    fn v3_the_driven_line_says_the_gate_is_root_s_file() {
        assert!(DRIVEN.contains("root's policy file"), "{DRIVEN}");
        assert!(!DRIVEN.contains("can turn derm's gate off"), "{DRIVEN}");
    }

    /// Review U-1: a harness with a gate, started by words that turn it off,
    /// is an ungated chat: refused without the flag, said with it.
    #[test]
    fn u1_words_that_turn_the_gate_off_need_ungated() {
        let off = Some("--disable hooks changes it");
        let mut p = Vec::new();
        let (code, why) = admit(7, "codex", true, off, false, true, &mut p).unwrap_err();
        assert!(
            code == 1 && why.contains("--disable hooks") && why.contains(UNGATED_FLAG),
            "{why}"
        );
        assert!(p.is_empty());
        assert!(admit(7, "codex", true, off, true, true, &mut p).unwrap());
        assert!(p.join(" ").contains("NO DERM GATE"));
        assert!(admit(7, "codex", true, off, true, false, &mut p).is_err());
    }

    /// C34 (a) and C37 (a) (red first): below Landlock ABI 6 every account
    /// chat is refused and nothing is asked, gated or not, `--ungated` or
    /// not. (Until C37, ABI 3 to 5 asked "run anyway", case 129's way; those
    /// assertions went with the question.)
    #[test]
    fn c37_below_abi_6_every_account_chat_is_refused_with_no_question() {
        for abi in [-1, 0, 1, 2, 3, 4, 5] {
            for (h, gated) in [
                ("claude-code", true),
                ("codex", true),
                ("pi", true),
                ("pi", false),
                ("opencode", false),
                ("other", false),
            ] {
                for flag in [false, true] {
                    let mut said = Vec::new();
                    let (code, why) =
                        admit(abi, h, gated, None, flag, true, &mut said).unwrap_err();
                    assert_eq!(code, STOPPED, "{abi} {h} {flag}");
                    for w in [
                        "cannot keep the agent from its sign-ins",
                        "No flag, setting or earlier answer changes this",
                        "--ungated",
                        "boundary.preAnswer",
                    ] {
                        assert!(why.contains(w), "{abi} {h}, {w}: {why}");
                    }
                    assert!(said.is_empty(), "{abi} {h} {flag}");
                }
            }
        }
        for abi in [6, 7, 9] {
            let mut said = Vec::new();
            assert_eq!(
                admit(abi, "codex", true, None, false, true, &mut said),
                Ok(false)
            );
            assert!(said.is_empty());
        }
    }

    /// C37 (a) (red first): the text names the kernel found, what is needed,
    /// how to check and how to upgrade. The ABI decides, never the version:
    /// it picks the text only.
    #[test]
    fn c37_the_refusal_names_the_kernel_and_the_upgrade() {
        for (abi, release) in [
            (4, "6.8.0-90-generic"),
            (0, "5.15.0-1-generic"),
            (-1, "6.11.9"),
            (5, "6.12.1"),
            (0, "odd"),
        ] {
            let why = no_account_chats(abi, release).unwrap();
            for w in [
                release,
                "Linux 6.12 or newer",
                "uname -r",
                "sudo apt install --install-recommends linux-generic-hwe-24.04",
                "reboot",
                "Ubuntu 22.04",
                "26.04",
            ] {
                assert!(why.contains(w), "{abi} {release}, {w}: {why}");
            }
            assert_eq!(abi > 0, why.contains(&format!("ABI {abi}")), "{why}");
        }
        // New enough, with Landlock off: no upgrade, the switch.
        for release in ["6.12.0", "6.12", "7.0.0-44-generic", "10.1.2"] {
            let why = no_account_chats(0, release).unwrap();
            for w in [
                release,
                "switched off",
                "landlock in /sys/kernel/security/lsm",
                "lsm=",
                "derm doctor",
            ] {
                assert!(why.contains(w), "{release}, {w}: {why}");
            }
            assert!(!why.contains("apt install"), "{why}");
        }
        // A distribution's backport counts.
        assert_eq!(no_account_chats(6, "5.14.0-600.el9"), None);
    }

    fn plan() -> Plan {
        Plan {
            program: "/home/person/.local/bin/claude".into(),
            args: vec!["-p".into(), "hi".into()],
            env_set: Vec::new(),
            env_remove: Vec::new(),
            kit: None,
            sandbox_name: None,
            srt_settings: None,
            folders: Vec::new(),
            state_dirs: Vec::new(),
            notes: Vec::new(),
            full_access: Vec::new(),
            asks_allow: false,
            companion: None,
            scratch_dir: None,
        }
    }

    /// F-1 (PG-F2), red first: the helper's `codexMcp` names Codex on the
    /// argv `rewrite` gives the helper, and the place right after derm's own
    /// `-c` pairs, past Codex's session subcommand and before the person's
    /// own words; and the tool spec never carries it.
    #[test]
    fn f1_the_helpers_codex_listing_points_past_derms_pairs_on_its_argv() {
        let mut p = plan();
        p.program = "/usr/local/bin/codex".into();
        p.args = vec!["exec".into(), "fix it".into()];
        let gate: Vec<String> = ["-c", "notify=[]", "-c", "hooks=1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let after = place_gate_args(&mut p.args, Some(0), "codex", &gate);
        assert_eq!(after, 5);
        let assign = vec![
            ("HOME".to_string(), "/h".to_string()),
            ("CODEX_HOME".to_string(), "/p/.codex".to_string()),
            ("PATH".to_string(), "/t:/usr/bin".to_string()),
        ];
        rewrite(
            &mut p,
            &Route {
                sudo: "/usr/bin/sudo",
                env_tool: "/usr/bin/env",
                helper: "/usr/local/bin/derm",
                user: "derm-max",
                assign: &assign,
                interpreter: &[],
                program: "/usr/local/bin/codex",
            },
            &[],
        );
        let i = p
            .args
            .iter()
            .position(|a| a == landlock::SUBCOMMAND)
            .unwrap();
        assert_eq!(p.args[i + 1], "--");
        let argv = &p.args[i + 2..];
        let m = codex_mcp_for("/acct/projects/.derm-tool", assign.len(), after);
        assert_eq!(argv[m.program], "/usr/local/bin/codex");
        assert_eq!(argv[m.program + 1], "exec");
        assert_eq!(argv[m.at - 1], "hooks=1");
        assert_eq!(argv[m.at], "fix it");
        assert_eq!(m.prefix, "/acct/projects/.derm-tool/prefix");
        assert_eq!(m.own, [project::SERVER]);
        assert_eq!(m.limit_secs, 10);
        // The listing sees derm's pairs, not the session's words.
        assert_eq!(
            landlock::codex_mcp::listing_argv(argv, &m).unwrap()[m.program + 1..],
            ["-c", "notify=[]", "-c", "hooks=1", "mcp", "list", "--json"]
        );
        // Without derm's words the place is where the harness's start.
        let mut bare = vec!["resume".to_string()];
        assert_eq!(place_gate_args(&mut bare, Some(0), "codex", &[]), 0);
    }

    #[test]
    fn the_launch_runs_the_helper_as_the_account_with_nothing_secret_on_argv() {
        let token = "c".repeat(64);
        let mut p = plan();
        p.env_set.push(("DERM_CHAT_TOKEN".into(), token.clone()));
        let spec = r#"{"version":1,"read":["/run/derm-agent/1000/c-1-x"]}"#;
        let set = vec![
            (
                "DERM_CHAT_TOKEN_FILE".to_string(),
                "/run/derm-agent/1000/c-1-x/chat.token".to_string(),
            ),
            (landlock::SPEC_VAR.to_string(), spec.to_string()),
        ];
        let assign = vec![
            (
                "HOME".to_string(),
                "/var/lib/derm/agents/max/projects/6853732bf2a99f2b/home".to_string(),
            ),
            (
                "PATH".to_string(),
                "/usr/local/bin:/usr/bin:/bin".to_string(),
            ),
        ];
        rewrite(
            &mut p,
            &Route {
                sudo: "/usr/bin/sudo",
                env_tool: "/usr/bin/env",
                helper: "/usr/local/bin/derm",
                user: "derm-max",
                assign: &assign,
                interpreter: &[],
                program: "/usr/local/bin/claude",
            },
            &set,
        );
        assert_eq!(p.program, "/usr/bin/sudo");
        assert_eq!(&p.args[..3], &["-n", "-u", "derm-max"]);
        let kept = p.args[3].strip_prefix("--preserve-env=").unwrap();
        for n in [
            "DERM_CHAT_TOKEN",
            "DERM_CHAT_TOKEN_FILE",
            landlock::SPEC_VAR,
        ] {
            assert!(kept.split(',').any(|k| k == n), "{n}: {kept}");
        }
        let i = p.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &p.args[i + 1..],
            &[
                "/usr/local/bin/derm",
                "landlock",
                "--",
                "/usr/bin/env",
                "HOME=/var/lib/derm/agents/max/projects/6853732bf2a99f2b/home",
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "/usr/local/bin/claude",
                "-p",
                "hi"
            ]
        );
        for a in &p.args {
            assert!(!a.contains(&token), "token on argv: {a}");
            assert!(!a.contains("/run/derm-agent"), "a bridge path on argv: {a}");
            assert!(!a.contains("\"version\""), "the spec on argv: {a}");
        }
        let get = |k: &str| {
            p.env_set
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get(landlock::SPEC_VAR).as_deref(), Some(spec));
    }

    /// An agent whose first line asks `env` for its interpreter (npm's Pi
    /// and Codex) starts by root's interpreter's full path, on the line the
    /// helper gets, with Codex's place counted past it.
    #[test]
    fn an_agents_own_start_looks_nothing_up_on_path() {
        let d = std::env::temp_dir().join(format!("derm-first-line-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let first = |bytes: &[u8]| {
            let f = d.join("agent");
            std::fs::write(&f, bytes).unwrap();
            interpreter(&f)
        };
        let sh = project::PATH
            .split(':')
            .map(|p| format!("{p}/sh"))
            .find(|p| Path::new(p).is_file())
            .unwrap();
        let s = |v: &[&str]| Ok(v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(first(b"#!/usr/bin/env sh\nx\n"), s(&[&sh]));
        assert_eq!(first(b"#! /bin/env sh"), s(&[&sh]));
        assert_eq!(
            first(b"#!/usr/bin/env -S sh -e  -u\n"),
            s(&[&sh, "-e", "-u"])
        );
        // Started by the kernel, or not followed: left as it is.
        for l in [
            &b"\x7fELF\x02\x01"[..],
            b"",
            b"#!/usr/bin/node\n",
            b"#!/bin/sh\nexec node x\n",
            b"#!/usr/bin/env\n",
            b"#!/usr/bin/env sh -e\n",
            b"#!/usr/bin/env -i sh\n",
            b"#!/usr/bin/env -S A=1 sh\n",
            b"#!/usr/bin/env -S sh \"a b\"\n",
            b"#!/usr/bin/env \xff\n",
        ] {
            assert_eq!(first(l), s(&[]), "{}", String::from_utf8_lossy(l));
        }
        let mut long = b"#!/usr/bin/env -S sh ".to_vec();
        long.extend([b'a'; 300]);
        assert_eq!(first(&long), s(&[]), "a line Linux would cut");
        let e = first(b"#!/usr/bin/env no-such-program-dpa\n").unwrap_err();
        assert!(
            e.contains("no-such-program-dpa") && e.contains(project::PATH),
            "{e}"
        );
        let words = first(b"#!/usr/bin/env -S sh -e\n").unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        let mut p = plan();
        p.args = vec!["-c".into(), "a=1".into(), "hi".into()];
        let assign = vec![("PATH".to_string(), "/t".to_string())];
        rewrite(
            &mut p,
            &Route {
                sudo: "/usr/bin/sudo",
                env_tool: "/usr/bin/env",
                helper: "/usr/local/bin/derm",
                user: "derm-max",
                assign: &assign,
                interpreter: &words,
                program: "/usr/local/bin/codex",
            },
            &[],
        );
        let i = p
            .args
            .iter()
            .position(|a| a == landlock::SUBCOMMAND)
            .unwrap();
        let argv = &p.args[i + 2..];
        assert_eq!(
            argv[..6],
            [
                "/usr/bin/env",
                "PATH=/t",
                &sh,
                "-e",
                "/usr/local/bin/codex",
                "-c"
            ]
        );
        let m = codex_mcp_for("/t", assign.len() + words.len(), 2);
        assert_eq!(
            (&*argv[m.program], &*argv[m.at]),
            ("/usr/local/bin/codex", "hi")
        );
        assert_eq!(
            landlock::codex_mcp::listing_argv(argv, &m).unwrap()[..5],
            argv[..5]
        );
    }

    #[test]
    fn the_harness_runs_only_from_a_root_owned_install_on_the_chats_path() {
        // `/bin/sh` is root's on every runner; a folder of this test's own
        // is not trusted unless the test runs as root.
        let (cand, real) = root_install("sh", "/nonexistent-dpa:/bin:/usr/bin").unwrap();
        assert_eq!(cand, "/bin/sh");
        assert!(real.starts_with('/'));
        let e = root_install("no-such-harness-dpa", project::PATH).unwrap_err();
        assert!(
            e.contains("sudo npm install -g") && e.contains(project::PATH),
            "{e}"
        );
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let d = std::env::temp_dir().join(format!("dpa-bin-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("h"), "#!/bin/sh\n").unwrap();
            let e = root_install("h", &d.to_string_lossy()).unwrap_err();
            assert!(e.contains("root-owned"), "{e}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// BT-15 (P box test, medium; red first): `sudo npm install -g` keeps
    /// each tarball entry's uid (node-tar's `preserveOwner` is true as root,
    /// `unpack.js:177-178`, read on the box), and Pi 1.6.0's install left 124
    /// files owned by other uids, one of them a login user's, under derm's
    /// "root-owned install", while derm checked only the entry script and its
    /// folders. The whole package the harness runs from is walked: every
    /// entry the trusted uid's and closed to group and other writes, a link
    /// only as itself, and the refusal names the `chown` line.
    #[test]
    fn bt_15_an_npm_harness_runs_only_from_a_package_closed_entry_by_entry() {
        use std::os::unix::fs::PermissionsExt;
        let me = derm_core::platform::effective_user();
        let base = std::env::temp_dir().join(format!("dpa-npm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let pkg = base.join("lib/node_modules/@earendil-works/pi-coding-agent");
        let dep = pkg.join("node_modules/proper-lockfile/lib");
        std::fs::create_dir_all(pkg.join("dist")).unwrap();
        std::fs::create_dir_all(&dep).unwrap();
        std::fs::write(pkg.join("dist/cli.js"), "#!/usr/bin/env node\n").unwrap();
        std::fs::write(pkg.join("package.json"), "{}").unwrap();
        std::fs::write(dep.join("lockfile.js"), "x").unwrap();
        std::os::unix::fs::symlink(
            "../proper-lockfile/lib/lockfile.js",
            pkg.join("node_modules/.bin-x"),
        )
        .unwrap();
        let real = pkg.join("dist/cli.js");
        assert_eq!(npm_package(&real).as_deref(), Some(pkg.as_path()));
        // Codex's unscoped layout, and a native binary in no package.
        let codex = base.join("lib/node_modules/codex/bin/codex.js");
        assert_eq!(
            npm_package(&codex).as_deref(),
            Some(base.join("lib/node_modules/codex").as_path())
        );
        assert_eq!(npm_package(Path::new("/usr/local/bin/claude")), None);
        assert_eq!(closed_package(&pkg, me), Ok(()));
        // One dependency's file others may write: refused, with the fix.
        std::fs::set_permissions(
            dep.join("lockfile.js"),
            std::fs::Permissions::from_mode(0o664),
        )
        .unwrap();
        let e = closed_package(&pkg, me).unwrap_err();
        assert!(
            e.contains("lockfile.js") && e.contains("chown -R root:root"),
            "{e}"
        );
        std::fs::set_permissions(
            dep.join("lockfile.js"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        // Another uid's file (as root only: chown needs it).
        if me == 0 {
            std::os::unix::fs::chown(dep.join("lockfile.js"), Some(501), None).unwrap();
            let e = closed_package(&pkg, 0).unwrap_err();
            assert!(e.contains("lockfile.js"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// R3-3 (P review 3, medium; red first): with Codex's nested platform
    /// package missing, its launcher took a binary from the project home's
    /// `.node_modules` (run here with Codex 0.167.2's real `bin/codex.js`:
    /// the planted program printed its line). An account Codex chat runs only
    /// when the platform package and its binary are inside the package derm
    /// walked.
    #[test]
    fn r3_3_an_account_codex_runs_only_with_its_native_binary_inside_its_package() {
        let Some((triple, plat)) = crate::run::codex_platform() else {
            return;
        };
        let base = std::env::temp_dir().join(format!("dpa-cx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let pkg = base.join("lib/node_modules/@openai/codex");
        std::fs::create_dir_all(pkg.join("bin")).unwrap();
        std::fs::write(pkg.join("bin/codex.js"), "#!/usr/bin/env node\n").unwrap();
        let e = codex_binary_inside(&pkg).unwrap_err();
        assert!(e.contains(plat) && e.contains(".node_modules"), "{e}");
        let dir = pkg.join("node_modules/@openai").join(plat);
        std::fs::create_dir_all(dir.join("vendor").join(triple).join("bin")).unwrap();
        std::fs::write(dir.join("package.json"), "{}").unwrap();
        assert!(codex_binary_inside(&pkg).is_err(), "no binary yet");
        let exe = dir.join("vendor").join(triple).join("bin/codex");
        // A link to a binary elsewhere is not inside the package.
        std::os::unix::fs::symlink("/bin/true", &exe).unwrap();
        assert!(codex_binary_inside(&pkg).is_err());
        std::fs::remove_file(&exe).unwrap();
        std::fs::write(&exe, "x").unwrap();
        assert_eq!(codex_binary_inside(&pkg), Ok(()));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// BT-18: the start says pathname sockets in another project are
    /// reachable and only flagged.
    #[test]
    fn bt_18_the_start_says_another_projects_pathname_sockets_are_reachable() {
        assert!(PATHNAME_SOCKETS_LINE.contains("pathname Unix socket in another project"));
        assert!(PATHNAME_SOCKETS_LINE.contains("does not block it"));
    }

    #[test]
    fn an_account_that_is_not_a_user_here_is_refused_by_name() {
        let a = Account {
            name: "derm-nosuchacct".into(),
            uid: 4_000_001,
            subscription: "x".into(),
            home: "/var/lib/derm/agents/nosuchacct".into(),
        };
        let why = check_account(&a).unwrap();
        assert!(
            why.contains("not a user here") && why.contains("derm agents add nosuchacct"),
            "{why}"
        );
    }

    #[test]
    fn a_helper_needs_a_root_copy_of_this_build() {
        // The test binary sits in a build folder: either root's (this
        // workspace) or the CI user's. Either way the answer names the fix
        // or is a path only root can change.
        match helper_binary() {
            Ok(p) => assert!(super::super::trusted_tool(&p, false).is_ok(), "{p}"),
            Err(e) => assert!(e.contains("sudo install -m 0755"), "{e}"),
        }
        let me = std::env::current_exe().unwrap();
        assert!(same_bytes(&me, &me));
        assert!(!same_bytes(&me, Path::new("/bin/sh")));
    }

    /// 0.2.1, review round 3, N-6: `wrap` itself stops an account Claude Code
    /// or Codex chat with no tool shell. A unit test cannot drive `wrap` (it
    /// needs root's installs, sudo and an agent account) and the VM always
    /// has bubblewrap, so this reads `wrap`'s own text: the refusal is
    /// called on the one `tool_dir`, returns on its error, and comes before
    /// the layer is laid on the chat (`with_layer`) and before the launch's
    /// environment is set. Dropping or moving the call fails here.
    #[test]
    fn v021_n6_wrap_stops_an_account_chat_with_no_tool_shell_before_laying_it_out() {
        let src = include_str!("chat.rs");
        let start = src.find("pub(crate) fn wrap(").expect("wrap");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("wrap's end")];
        let call =
            "project::account_shell_refusal(&harness, tool_dir.as_deref()).map_err(|e| (1, e))?;";
        assert_eq!(
            body.matches(call).count(),
            1,
            "the refusal is called once in wrap"
        );
        assert_eq!(body.matches("let tool_dir").count(), 1, "one tool_dir");
        // Review round 4, N-7: a statement of `wrap`'s own block, on a line
        // of its own at the block's indent, so not commented out and not
        // under an `if`, a `match` arm or a closure (rustfmt, which CI
        // checks, would indent those deeper), and with no attribute such
        // as `#[cfg(..)]` on it.
        let line = format!("\n    {call}\n");
        let at_line = body
            .find(&line)
            .expect("the call is a statement of wrap's block");
        let before = body[..at_line].rsplit('\n').next().unwrap_or("");
        assert!(!before.trim_start().starts_with("#["), "{before}");
        let dir = body.find("let tool_dir = ").expect("tool_dir");
        let at = body.find(call).expect("the call");
        let laid = body.find("project::with_layer(").expect("with_layer");
        let spec = body.find("landlock::SPEC_VAR").expect("the spec is set");
        assert!(
            dir < at && at < laid && at < spec,
            "{dir} {at} {laid} {spec}"
        );
    }
}
