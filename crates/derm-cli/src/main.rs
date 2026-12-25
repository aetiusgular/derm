//! `derm`: the command line. `main.rs` only dispatches; each subcommand lives
//! in its own folder and is owned by one lane (plans/parallel_build_tk.md,
//! section 2, point 5): `connect/` lane C, `run/` lane D, `watch/` lane J in
//! wave 2; in wave 4 `connect/` is lane Q's, `run/`, `watch/`, `acp/` and
//! `doctor/` lane R's (section 7a); in wave 5 `cu/` is lane U's, `setup/` lane
//! W's and `platform/` lane Z's (section 7c); in wave 6 `init/` is lane 6B's,
//! `audit/` lane 6E's and `secret/` lane 6C's (the wave 6 base's stubs). No
//! lane edits this file during a wave; a new subcommand is a request for
//! integration.

mod acp;
// The accounts build, lane L4 (`agents/`; plans/parallel_build_accounts.md),
// a request for integration: the lane needs the module declared to build it.
mod agents;
// Wave 6 (the wave 6 base): `audit/` lane 6E, `init/` lane 6B, `secret/`
// lane 6C.
mod audit;
mod connect;
// Wave 5 (the wave 5 base): `cu/` lane U, `setup/` lane W, `platform/` lane Z.
mod cu;
mod doctor;
// Wave 5b (the wave 5b base): `gate/` (integration's; `gate/serve/` lane
// 5bC), `hook/` (`claude_format/` lane 5bA, `native/` lane 5bB), `enter/`
// (lane 5bD).
mod enter;
mod gate;
mod hook;
mod init;
mod mcp;
mod platform;
// Step P (the base, 20 Nov 2026): `derm project`, lane PA's; wired into
// `derm run` by P integration (request PA-6). Agent accounts are Linux
// only, so off Linux parts of it are unused (CI's macOS and Windows jobs).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod project;
mod run;
// Step P's red tests that call derm-cli's own functions (the base; no lane's).
#[cfg(all(test, target_os = "linux"))]
mod contracts_acctp;
// macOS accounts' red tests that call derm-cli's own functions (the B base;
// no lane's). Unix: the registry's trust check is `cfg(unix)`.
#[cfg(all(test, unix))]
mod contracts_acctb;
mod secret;
#[cfg(unix)]
mod setup;
// Executables the unit tests write and run, written from a child (rules
// case 154); shared with the integration tests.
#[cfg(all(test, unix))]
#[path = "../tests/support/exec.rs"]
mod test_exec;
// Step S (sign-in modes, plans/toolkit_agent_accounts_plan.md 3.5): `derm
// signin`, and the mode rules `derm run` and `derm agents` share.
mod signin;
// `derm kit register`, run by derm's sbx kit inside its VM (19 Nov 2026).
mod tools;
mod vmkit;
mod watch;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Case 114: `derm run` holds a chat token and the harness it starts
    // inherits the limit (P2-4).
    derm_core::platform::no_core_dumps();
    // The macOS root helper (contracts/macos-accounts.md C5, lane B1's
    // request I-1): the root copy installed as
    // /usr/local/lib/derm/bin/derm-macos-account is this binary, told by its
    // own name, before any argument parsing, config, logging or environment
    // read. A non-UTF-8 argument is refused.
    #[cfg(target_os = "macos")]
    {
        let mut raw = std::env::args_os();
        let named = raw.next().is_some_and(|a0| {
            std::path::Path::new(&a0).file_name()
                == Some(std::ffi::OsStr::new("derm-macos-account"))
        });
        if named {
            let Some(rest) = raw
                .map(|a| a.into_string().ok())
                .collect::<Option<Vec<String>>>()
            else {
                eprintln!("derm-macos-account: refused: an argument is not UTF-8");
                return ExitCode::from(1);
            };
            return run::user::macos::helper::main(&rest);
        }
        // The installer's root-only run-as (design p3c (a) (1), review
        // condition C1): after the helper's arm, so sudo's rule (which runs
        // only a program named `derm-macos-account`) never reaches it; the
        // entry itself refuses unless the real and effective uid are 0 and
        // this is derm's root copy. Before config, logging or any thread.
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).take(2).collect();
        if args.len() == 2 && args[0] == "agents" && args[1] == "macos-run-as" {
            let Some(rest) = std::env::args_os()
                .skip(3)
                .map(|a| a.into_string().ok())
                .collect::<Option<Vec<String>>>()
            else {
                eprintln!("derm agents macos-run-as: refused: an argument is not UTF-8");
                return ExitCode::from(1);
            };
            return run::user::macos::run_as::main(&rest);
        }
    }
    // F-2 (P2R-2, condition C2-1): derm as the interpreter of an account
    // chat's tool entry (`#!<derm> --derm-tool-entry=...`), before any
    // config, logging or environment read, and with the caller's arguments
    // as bytes: every `/bin/sh` in a Codex chat's layer comes here.
    #[cfg(target_os = "linux")]
    {
        let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if raw
            .first()
            .is_some_and(|a| a.as_encoded_bytes().starts_with(run::ENTRY_FLAG.as_bytes()))
        {
            return ExitCode::from(run::tool_entry_main(&raw));
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(unix)]
    leave_own_shims(&args);
    // What an exited harness left running outlives `derm`, as on Unix (case
    // 68); until `derm` returns, or unwinds out of here, a late console close
    // can still end it (WW5-7, FPWR-3).
    #[cfg(windows)]
    let _release = Release;
    let code = dispatch(&args);
    ExitCode::from(code)
}

/// Takes derm's own shims (`derm setup`, `~/.derm/bin`) off `PATH` for the
/// verbs that look for an agent there, and so for the agent they start. The
/// chat of a command with no preset keeps them: an agent that it starts by its
/// name then gets a chat of its own from its shim, with derm's gate and tap.
/// Here, before any thread, because it changes this process's environment.
#[cfg(unix)]
fn leave_own_shims(args: &[String]) {
    let cwd = match args.first().map(String::as_str) {
        Some("run" | "acp") if run::boundary::no_preset(&args[1..]) => return,
        Some("run" | "acp") => run::boundary::named_cwd(&args[1..]),
        Some("status" | "doctor" | "connect" | "init" | "setup") => None,
        _ => return,
    };
    setup::shims::leave_path(cwd);
}

/// Releases the jobs of exited harnesses when `main` ends, a panic included.
#[cfg(windows)]
struct Release;

#[cfg(windows)]
impl Drop for Release {
    fn drop(&mut self) {
        platform::windows::exec::release_left();
    }
}

/// What derm says when `HOME` is not the home of the person's user record.
/// derm's files are in the record's home and a harness's under `HOME`, so a
/// verb that writes or guards both stops; the others go on.
fn home_moved(verb: Option<&str>) -> Option<u8> {
    let verb = verb?;
    let stops = ["run", "acp", "connect", "init", "setup"].contains(&verb);
    if !stops && !["status", "watch", "doctor"].contains(&verb) {
        return None;
    }
    let (env, own) = derm_core::runtime::moved_home()?;
    eprintln!(
        "derm {verb}: HOME is {}, but your user record says {}: derm keeps its policy, settings and daemon there and never goes by HOME{}",
        env.display(),
        own.display(),
        if stops { "; unset HOME or set it to that folder" } else { "" }
    );
    stops.then_some(2)
}

fn dispatch(args: &[String]) -> u8 {
    if let Some(code) = home_moved(args.first().map(String::as_str)) {
        return code;
    }
    match args.first().map(String::as_str) {
        Some("connect") => connect::main(&args[1..]),
        Some("run") => run::main(&args[1..]),
        Some("watch") | Some("status") => watch::main(args),
        // Computer use's controls (toolkit plan T1.5; integration w2), through
        // lane U's folder since the wave 5 base.
        Some("cu") => cu::main(&args[1..]),
        // Wave 5 lane W (the wave 5 base's stub).
        #[cfg(unix)]
        Some("setup") => setup::main(&args[1..]),
        // `derm setup` writes private files with Unix modes; its Windows form
        // (ACLs through derm_core::platform) is not built (integration w5's
        // close; docs/install/windows.md says nothing installs on Windows yet).
        #[cfg(not(unix))]
        Some("setup") => {
            eprintln!("derm setup: not built for Windows yet (docs/install/windows.md)");
            2
        }
        // Wave 4 lane R (integration w2's scaffold).
        Some("acp") => acp::main(&args[1..]),
        Some("doctor") => doctor::main(&args[1..]),
        // Wave 5b (the wave 5b base): the gate in Rust.
        Some("hook") => hook::main(&args[1..]),
        Some("gate") => gate::main(&args[1..]),
        Some("enter") => enter::main(&args[1..]),
        // derm's one entry in an agent's MCP servers, which the agent starts.
        Some("mcp") => mcp::main(&args[1..]),
        // Run by derm's sbx kit inside its VM, and refused anywhere else.
        Some("kit") => vmkit::main(&args[1..]),
        // Wave 6 (the wave 6 base's stubs).
        Some("init") => init::main(&args[1..]),
        Some("audit") => audit::main(&args[1..]),
        Some("secret") => secret::main(&args[1..]),
        // The tools behind that entry, as the person adds and removes them.
        Some("tools") => tools::main(&args[1..]),
        Some("agents") => agents::main(&args[1..]),
        // Step P (the base's stub): lane PA's `derm project`.
        Some("project") => project::main(&args[1..]),
        // Step S1: a sign-in's mode, ask or auto.
        Some("signin") => signin::main(&args[1..]),
        // The accounts build (lane L1's request L1-3): run by derm run, as
        // an agent account through sudo, from root's copy of derm; it makes
        // the chat's Landlock domain and execs the harness.
        #[cfg(target_os = "linux")]
        Some("landlock") => run::landlock_main(&args[1..]),
        Some("--version") => {
            // ` (<commit>)` on any build but the release's own tag
            // (`build.rs`; BW6-9, MW6-1, WW6-10).
            println!(
                "derm {}{}{}",
                env!("CARGO_PKG_VERSION"),
                env!("DERM_BUILD_SUFFIX"),
                agents::macos::off::VERSION_SUFFIX
            );
            0
        }
        _ => {
            eprintln!("usage: derm <connect|run|watch|status|cu|acp|doctor|setup|hook|gate|enter|kit|init|audit|secret|agents|project|signin|mcp|tools|landlock|--version> ...");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::dispatch;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn unknown_or_empty_command_is_usage_error() {
        assert_eq!(dispatch(&s(&[])), 2);
        assert_eq!(dispatch(&s(&["frobnicate"])), 2);
    }

    #[test]
    fn version_exits_zero() {
        assert_eq!(dispatch(&s(&["--version"])), 0);
    }

    #[test]
    fn each_subcommand_reaches_its_module() {
        // With no arguments each answers its usage error (2); the point is
        // that none panics. `status` is left out: it is a real report since
        // wave 2 (exit 0) and reads the machine's daemon socket and agent
        // config files, which a unit test must not (lane J's request 2,
        // integration w2). `watch::status` has its own tests on fixtures.
        for cmd in [
            "connect", "run", "watch", "cu", "acp", "doctor", "setup", "hook", "gate", "enter",
            "kit", "init", "audit", "secret", "agents", "signin", "tools",
        ] {
            assert_eq!(dispatch(&s(&[cmd])), 2, "{cmd}");
        }
        // Linux only: `derm landlock` with no `--` and program is a usage
        // error too, and starts nothing.
        #[cfg(target_os = "linux")]
        assert_eq!(dispatch(&s(&["landlock"])), 2);
    }
}
