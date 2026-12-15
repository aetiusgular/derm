use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use super::*;

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "derm-owndriven-{name}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn w(l: &[&str]) -> Vec<String> {
    l.iter().map(|s| s.to_string()).collect()
}

/// 13 Dec 2026 08:05 UTC.
const AT: u64 = 1_797_149_100;

fn env_file(dir: &Path, text: &str) -> PathBuf {
    let f = dir.join(".env");
    std::fs::write(&f, text).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&f)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(AT))
        .unwrap();
    f
}

/// Tony (13 Dec 09:54, point 2): a Codex chat of your own that a program
/// drives is told so, by the same words C47 reads on an account.
#[test]
fn a_driven_codex_chat_of_your_own_is_told_and_not_refused() {
    for line in [
        &["app-server"][..],
        &["exec-server"],
        &["remote-control"],
        &["mcp-server"],
        &["-c", "x=1", "app-server", "--listen", "stdio://"],
    ] {
        assert!(driver_word(&w(line)).is_some(), "{line:?}");
        let home = scratch("driven");
        let lines = start_lines(&w(line), &home);
        assert_eq!(lines, vec![DRIVEN_OWN.to_string()], "{line:?}");
    }
    for line in [
        &[][..],
        &["exec", "--json", "fix it"],
        // (It held `["--", "app-server"]`, now driven: every word is read.)
        &["fix the app-server tests"],
    ] {
        assert_eq!(driver_word(&w(line)), None, "{line:?}");
        assert!(
            start_lines(&w(line), &scratch("plain")).is_empty(),
            "{line:?}"
        );
    }
}

/// Tony's point 1, said at the start: the gate, a saved sign-in and `.env`.
#[test]
fn the_driven_line_says_what_the_program_can_do() {
    assert!(DRIVEN_OWN.starts_with("derm run: a program drives this chat: "));
    for words in [
        "turn derm's gate off",
        "sign-in",
        "later Codex chats",
        ".env",
        "every later Codex start",
    ] {
        assert!(DRIVEN_OWN.contains(words), "{words}: {DRIVEN_OWN}");
    }
    assert!(!DRIVEN_OWN.contains("root's policy file"), "{DRIVEN_OWN}");
}

/// Codex's own rule for its home (`utils/home-dir/src/lib.rs:13-60`).
#[test]
fn the_codex_home_is_codex_home_or_dot_codex() {
    let home = Path::new("/home/p");
    assert_eq!(codex_home(None, home), home.join(".codex"));
    assert_eq!(codex_home(Some(""), home), home.join(".codex"));
    assert_eq!(codex_home(Some("/srv/cx"), home), PathBuf::from("/srv/cx"));
}

/// Tony's point 3: `.env` is named with its last-changed time, and nothing
/// from its contents.
#[test]
fn a_codex_home_with_env_is_named_with_its_time_and_never_its_contents() {
    let dir = scratch("env");
    assert_eq!(env_line(&dir), None);
    env_file(
        &dir,
        "OPENAI_BASE_URL=https://canary.example\nSECRET_CANARY=zq81\n",
    );
    let line = env_line(&dir).expect("a line for .env");
    assert!(
        line.contains(&dir.join(".env").display().to_string()),
        "{line}"
    );
    assert!(line.contains("2026-12-13 08:05 UTC"), "{line}");
    for canary in [
        "canary",
        "zq81",
        "OPENAI_BASE_URL",
        "SECRET_CANARY",
        "https",
    ] {
        assert!(!line.contains(canary), "{canary}: {line}");
    }
    assert_eq!(start_lines(&[], &dir), vec![line.clone()]);
    assert_eq!(
        start_lines(&w(&["app-server"]), &dir),
        vec![DRIVEN_OWN.to_string(), line]
    );
}

/// The file is never opened: a FIFO named `.env` would block an open for
/// reading with no writer, and `lstat` does not.
#[cfg(unix)]
#[test]
fn env_line_never_opens_the_file() {
    let dir = scratch("fifo");
    let fifo = std::ffi::CString::new(dir.join(".env").to_str().unwrap()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let at = dir.clone();
    std::thread::spawn(move || {
        let _ = tx.send(env_line(&at));
    });
    let got = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("env_line returned without opening the FIFO");
    assert!(got.is_some_and(|l| l.contains(".env")));
}

/// A link named `.env` is named too, by the link's own time; its target is
/// neither followed nor read.
#[cfg(unix)]
#[test]
fn a_link_named_env_is_named_and_not_followed() {
    let dir = scratch("link");
    std::os::unix::fs::symlink(dir.join("nowhere"), dir.join(".env")).unwrap();
    assert!(env_line(&dir).is_some_and(|l| l.contains(".env")));
}

/// Where the lines are said: a Codex chat as you, not on an account (whose
/// own C47 refusal and Codex home apply) and not in sbx's VM.
#[test]
fn the_lines_are_for_a_codex_chat_of_your_own_only() {
    let dir = scratch("where");
    env_file(&dir, "X=1\n");
    let words = w(&["app-server"]);
    let both = vec![DRIVEN_OWN.to_string(), env_line(&dir).unwrap()];
    assert_eq!(lines_for("codex", false, false, &words, &dir), both);
    assert!(lines_for("codex", true, false, &words, &dir).is_empty());
    // Changed for Tony's word of 13 Dec 15:48 (G4 v6): under sbx the
    // driven-chat line is said too, in its sbx wording; the .env notice is
    // not, since the VM's Codex home is not yours (this said "empty").
    // Changed again for V-1 of the v6 review: a Codex chat under sbx gets
    // its own VM line, since the VM's Codex gate is derm's plugin in the
    // agent's own config.toml, which the program can turn off (this said
    // DRIVEN_SBX, the Claude Code line).
    assert_eq!(
        lines_for("codex", false, true, &words, &dir),
        vec![DRIVEN_SBX_CODEX.to_string()]
    );
    assert!(lines_for("codex", false, true, &[], &dir).is_empty());
    // A Codex word does not make another agent's chat a driven one.
    for h in ["claude-code", "pi", "cursor"] {
        assert!(lines_for(h, false, false, &words, &dir).is_empty(), "{h}");
    }
}

/// Tony, 13 Dec 15:48 (G4 v6): a Claude Code chat of your own that a program
/// drives (`--input-format stream-json`, as C38 (b) reads it) is told so,
/// not refused; on an account C48 refuses it instead.
#[test]
fn a_driven_claude_code_chat_of_your_own_is_told_and_not_refused() {
    let dir = scratch("claude");
    env_file(&dir, "X=1\n");
    for line in [
        &["-p", "--input-format", "stream-json"][..],
        &["--input-format=stream-json", "-p"],
        &["-p", "hi", "--input-format", "stream-json", "--", "x"],
    ] {
        assert!(claude_driven(&w(line)), "{line:?}");
        assert_eq!(
            lines_for("claude-code", false, false, &w(line), &dir),
            vec![DRIVEN_OWN_CLAUDE.to_string()],
            "{line:?}: no .env notice for Claude Code"
        );
        assert_eq!(
            lines_for("claude-code", false, true, &w(line), &dir),
            vec![DRIVEN_SBX.to_string()],
            "{line:?}"
        );
        assert!(lines_for("claude-code", true, false, &w(line), &dir).is_empty());
        assert!(lines_for("pi", false, false, &w(line), &dir).is_empty());
    }
    for line in [
        &["-p", "hi"][..],
        &["-p", "hi", "--output-format", "stream-json"],
        // (It held `["--", "--input-format", "stream-json"]`, now driven:
        // every word is read, the lane 4 review's second high finding.)
    ] {
        assert!(!claude_driven(&w(line)), "{line:?}");
        assert!(lines_for("claude-code", false, false, &w(line), &dir).is_empty());
    }
}

/// What the Claude Code line says, and only that: the program can turn
/// derm's gate off (C41 `claude-1-control`, `claude-5b`, by run at 2.1.339)
/// and answers Claude Code's permission asks itself (`can_use_tool`, Agent
/// SDK 0.3.337 `sdk.d.ts:5486-5492`). No sign-in is claimed.
#[test]
fn the_claude_code_line_says_what_the_program_can_do() {
    assert!(DRIVEN_OWN_CLAUDE.starts_with("derm run: a program drives this chat: "));
    for words in [
        "Claude Code chat of your own",
        "turn derm's gate off",
        "permission asks",
        "settings and hooks that later Claude Code chats read",
    ] {
        assert!(
            DRIVEN_OWN_CLAUDE.contains(words),
            "{words}: {DRIVEN_OWN_CLAUDE}"
        );
    }
    assert!(
        !DRIVEN_OWN_CLAUDE.contains("sign-in"),
        "{DRIVEN_OWN_CLAUDE}"
    );
}

/// V-1 of the v6 review: in sbx's VM Codex's gate is derm's plugin in the
/// agent's own `config.toml` (`run/boundary/sbx.rs:659`;
/// `packaging/sbx-kit/codex/setup.sh:17-25`), so the program can turn it off
/// through `thread/start`'s `config` map, as outside (Codex
/// `config_manager.rs:704-711`). The line says DRIVEN_OWN's content, worded
/// for the VM.
#[test]
fn codexs_sbx_line_says_the_program_can_turn_the_gate_off_in_the_vm() {
    assert!(DRIVEN_SBX_CODEX.starts_with("derm run: a program drives this chat: "));
    for words in [
        "sbx's VM",
        "turn derm's gate off",
        "save a sign-in",
        ".env in the VM's Codex home",
        "the VM stays the boundary",
    ] {
        assert!(
            DRIVEN_SBX_CODEX.contains(words),
            "{words}: {DRIVEN_SBX_CODEX}"
        );
    }
    assert!(
        !DRIVEN_SBX_CODEX.contains("your Codex home"),
        "{DRIVEN_SBX_CODEX}"
    );
}

/// Under sbx the gate is in the VM (`packaging/sbx-kit/claude/install.sh`:
/// Claude Code's managed settings), so the line says what derm already says
/// there (`run/boundary/sbx.rs`): the agent has sudo in the VM and could
/// remove the gate, and the VM stays the boundary.
#[test]
fn the_sbx_line_says_what_holds_in_the_vm() {
    assert!(DRIVEN_SBX.starts_with("derm run: a program drives this chat: "));
    for words in [
        "sbx's VM",
        "sudo",
        "could remove derm's gate",
        "the VM stays the boundary",
    ] {
        assert!(DRIVEN_SBX.contains(words), "{words}: {DRIVEN_SBX}");
    }
}
