//! `derm-daemon --foreground [--socket PATH] [--data-dir PATH]`: binds the
//! socket and serves until killed. A service manager runs it (the systemd
//! and launchd units in `units/`). `--socket` and `--data-dir` take
//! absolute paths and exist for tests; clients find the default socket by
//! the contract's rule. Prompt and reply text is kept only with the content
//! switch on (`~/.derm/settings.json`), in content files, never in a record.

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: derm-daemon --version\n       derm-daemon --foreground [--socket PATH] [--data-dir PATH]\n       derm-daemon cu-mcp\n       derm-daemon project-mcp\n       derm-daemon collector-plan --binary ABSOLUTE_PATH";

fn main() -> ExitCode {
    // Case 114 before anything mints a token or reads a request (P2-4).
    derm_core::platform::no_core_dumps();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--version") {
        println!("derm-daemon {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    // The computer-use MCP server a harness starts (lane K's relay; request
    // 1 to integration w2). It reads the chat token `derm run` gave the
    // harness and the bridge address beside the daemon's socket; with
    // neither it answers as an empty server and never exits early (case 39).
    #[cfg(feature = "computer-use")]
    if args.first().map(String::as_str) == Some("cu-mcp") {
        return ExitCode::from(u8::try_from(derm_daemon::computer_use::relay::run()).unwrap_or(1));
    }
    // Step P's project tools for a chat in a project (lane PE, request
    // PE-R5; `contracts/project-tools.md` section 1): `derm_message` and
    // `derm_terminal_read`. Like `cu-mcp` it stays up with no daemon or
    // token and answers an error (case 39).
    if args.first().map(String::as_str) == Some("project-mcp") {
        return ExitCode::from(u8::try_from(derm_daemon::project::mcp::run()).unwrap_or(1));
    }
    if args.first().map(String::as_str) == Some("collector-plan") {
        return collector_plan(&args[1..]);
    }
    let Some(mut paths) = derm_daemon::service::default_paths() else {
        eprintln!("derm-daemon: no HOME or XDG_RUNTIME_DIR");
        return ExitCode::from(2);
    };
    let mut foreground = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--foreground" => foreground = true,
            "--socket" | "--data-dir" => {
                let Some(value) = args.get(i + 1).map(PathBuf::from) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                if !value.is_absolute() {
                    eprintln!("derm-daemon: {} needs an absolute path", args[i]);
                    return ExitCode::from(2);
                }
                if args[i] == "--socket" {
                    paths.socket = value;
                } else {
                    paths.data = value;
                }
                i += 1;
            }
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if !foreground {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    // Records never keep prompt or reply text: with the content switch on
    // (`~/.derm/settings.json`) it goes to content files instead.
    // `DERM_LOG_CONTENT` is gone (lane S's request 3, integration w5).
    let running = match derm_daemon::service::start(paths, false) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("derm-daemon: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!(
        "derm-daemon: listening on {}; log in {}",
        running.paths.socket.display(),
        running.paths.log_dir().display()
    );
    let listener = match running.listener.try_clone() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("derm-daemon: socket: {e}");
            return ExitCode::from(1);
        }
    };
    // Lane K's seam (wave 2): the Mac collector's registration and the
    // computer-use bridge. Does nothing until lane K fills it.
    derm_daemon::collector::start(&running.daemon, &running.paths);
    // The servers of the tools that the person signed in to.
    #[cfg(target_os = "macos")]
    derm_daemon::tools::start(&running.daemon);
    // Wave 5b lane 5bE: the Windows OS feed (the derm-sysmon service's
    // client); it waits and retries while the service is not installed.
    #[cfg(windows)]
    derm_daemon::platform::windows::sysmon_feed::start(&running.daemon);
    // Serves until the listener fails; `running` (and the pid file's lock)
    // lives until then.
    derm_daemon::socket::serve(listener, running.daemon.clone());
    drop(running);
    ExitCode::from(1)
}

/// `derm-daemon collector-plan --binary <abs path>`: prints, as JSON, what
/// installing the macOS collector would do (the plist, the root commands
/// with every tool by absolute path, the collector's SHA-256 and this
/// daemon as its peer), staging the plist 0600 under the data folder. It
/// runs nothing as root: the commands are for you to read and run (rules
/// section 5, item 2; lane K's request 1). macOS only.
fn collector_plan(args: &[String]) -> ExitCode {
    if !cfg!(target_os = "macos") {
        eprintln!("derm-daemon collector-plan: the collector is macOS only");
        return ExitCode::from(2);
    }
    let binary = match args {
        [flag, path] if flag == "--binary" => PathBuf::from(path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(paths) = derm_daemon::service::default_paths() else {
        eprintln!("derm-daemon: no HOME or XDG_RUNTIME_DIR");
        return ExitCode::from(2);
    };
    let peer = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("derm-daemon collector-plan: cannot find this binary: {e}");
            return ExitCode::from(1);
        }
    };
    match derm_daemon::collector::install_plan(&paths, &binary, &peer) {
        Ok(plan) => match serde_json::to_string_pretty(&plan) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("derm-daemon collector-plan: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("derm-daemon collector-plan: {e}");
            ExitCode::from(1)
        }
    }
}
