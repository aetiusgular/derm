//! How derm looks after a chat whose project comes to take its gate away, whatever the
//! agent, and how it ends one.

use super::*;
use std::time::{Duration, Instant};

const SWITCH: &str = r#"{"disableAllHooks":true}"#;
/// As long, and says nothing.
const OTHER: &str = r#"{"disableAllHooks":null}"#;

/// How long derm takes to end `chat` once `change` is made.
fn ends_after(mut chat: std::process::Child, change: impl FnOnce()) -> Option<Duration> {
    change();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if chat.try_wait().unwrap().is_some() {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = Command::new("kill").arg(chat.id().to_string()).output();
    let _ = chat.wait();
    None
}

/// derm sees a file that has been changed under its length and its time.
#[test]
fn a_file_with_the_same_length_and_time_is_another() {
    let c = copilot_cli::copilot("end-same");
    let file = c.brings(".github/copilot/settings.json", OTHER);
    let chat = c.stays("stay");
    std::thread::sleep(Duration::from_millis(700));
    let took = ends_after(chat, || {
        let time = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::fs::write(&file, SWITCH).unwrap();
        let file = std::fs::File::options().write(true).open(&file).unwrap();
        file.set_modified(time).unwrap();
    });
    assert!(took.is_some());
}

/// The project's own settings are looked at in time, whatever else there is to look at.
#[test]
fn many_other_files_do_not_hold_up_the_look_at_the_settings() {
    let copilot = copilot_cli::copilot("end-trees");
    copilot.brings(".git/HEAD", "ref: refs/heads/main\n");
    for n in 0..5000 {
        let there = format!("{}/none/{n}/.git\n", copilot.root.display());
        copilot.brings(&format!(".git/worktrees/{n}/gitdir"), &there);
    }
    let openclaude = openclaude::openclaude("end-skills");
    for n in 0..3000 {
        openclaude.brings(
            &format!(".openclaude/skills/{n}/SKILL.md"),
            "---\nname: x\n---\n",
        );
    }
    let off = r#"{"env":{"SHELLOPTS":"noexec"}}"#;
    for (c, name, text) in [
        (copilot, ".github/copilot/settings.json", SWITCH),
        (openclaude, ".openclaude/settings.json", off),
    ] {
        let chat = c.stays("stay");
        std::thread::sleep(Duration::from_millis(700));
        let took = ends_after(chat, || drop(c.brings(name, text)));
        let is_soon = took.is_some_and(|took| took < Duration::from_secs(5));
        assert!(is_soon, "{}: {took:?}", c.agent);
    }
}

/// An agent takes a hook that ends without an answer for none, and runs the call. So the
/// agent ends before derm's hook, which waits for you here: for what a pipe has to say.
#[test]
fn a_call_that_waits_for_an_answer_does_not_run_as_the_chat_ends() {
    let text = r#"#!/bin/sh
trap : TERM
mkfifo "@ROOT/pipe" 2>/dev/null
exec 3<>"@ROOT/pipe"
echo >"@ROOT/up"
'@DERM' hook copilot-cli pre <&3 >/dev/null 2>&1
echo ran >"@ROOT/said"
sleep 20 >/dev/null 2>&1
"#;
    let c = Case::new("end-waits", "copilot-cli", "copilot", text, "");
    c.yours(".copilot/hooks/derm.json", &copilot_cli::own(""));
    for _ in 0..5 {
        let chat = c.stays("stay");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!c.root.join("said").exists());
        let file = c.root.join("project/.github/copilot/settings.json");
        let took = ends_after(chat, || {
            drop(c.brings(".github/copilot/settings.json", SWITCH))
        });
        assert!(took.is_some());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!c.root.join("said").exists());
        std::fs::remove_file(file).unwrap();
        std::fs::remove_file(c.root.join("up")).unwrap();
    }
}
