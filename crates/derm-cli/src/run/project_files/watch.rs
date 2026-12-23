//! Looks at a project while a chat runs there, for an agent that may still take up what
//! takes derm's gate away, and ends the chat then.
//!
//! Gemini CLI reads its settings when it starts, and it starts itself again within the
//! chat after a change of its settings, its sign-in or the trust in a folder. A project's
//! file that came in meanwhile, by `git pull` say, counts from then on (0.74.1; run). A
//! chat that goes on until then with `/clear` or the next prompt keeps the gate.
//! OpenClaude and Qwen Code take up theirs within a second or two, and Copilot CLI with
//! `/clear`, or once the chat goes into a new worktree. Command Code does with a new
//! session too (read).
//!
//! derm goes by the same rule as at the start, and looks into the files again only once one
//! has changed. One that is no JSON does not end a chat, since you may be writing it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use super::{command_code, copilot_cli, gemini, openclaude, qwen_code, Sure, Taken};
use crate::run::args::Args;
use crate::run::exec;
use crate::watch::status::Env;

/// How often derm looks, at up to `MANY` files. At more it looks less often, so that it
/// takes no more of the processor.
const EVERY: Duration = Duration::from_millis(200);
const MANY: usize = 50;
/// How long an agent has to end by itself: each of the three does in a quarter of a second.
const GRACE: Duration = Duration::from_secs(2);

/// A chat that derm looks after.
pub struct Watch {
    over: Arc<AtomicBool>,
    looks: JoinHandle<Option<Taken>>,
    /// How to go on with the chat.
    go_on: String,
}

impl Watch {
    /// Looks after the chat `id` that `a` starts in `cwd`, by `derm acp` where `acp`. Its
    /// agent has the process id `agent`. `None` for an agent that takes up nothing of the
    /// kind while it runs.
    pub fn start(a: &Args, cwd: &Path, acp: bool, id: &str, agent: u32) -> Option<Watch> {
        type Files = fn(&[String], &Env) -> Vec<PathBuf>;
        type Takes = Box<dyn Fn(&[String], &Env) -> Option<Taken> + Send>;
        let mut env = Env::real();
        env.cwd = Some(super::project(a, cwd));
        let (words, chat) = (a.rest.clone(), id.to_string());
        let (files, taken, resume): (Files, Takes, &str) = match a.harness.id {
            _ if a.ungated => return None,
            "command-code" => (
                |_, env| command_code::files(env),
                Box::new(|_, env| command_code::taken(env)),
                "--continue",
            ),
            "copilot-cli" => {
                let before = copilot_cli::off_before(&words, &env);
                (
                    |_, env| copilot_cli::files(env),
                    Box::new(move |_, env| copilot_cli::taken_since(&before, env)),
                    "--continue",
                )
            }
            "gemini" => (gemini::files, Box::new(gemini::taken), "--resume latest"),
            "openclaude" => (
                openclaude::files,
                Box::new(move |words, env| openclaude::taken(words, env, Some(&chat))),
                "--continue",
            ),
            "qwen-code" => (
                |_, env| qwen_code::files(env),
                Box::new(|_, env| qwen_code::taken(env)),
                "--continue",
            ),
            _ => return None,
        };
        let over = Arc::new(AtomicBool::new(false));
        let is_over = over.clone();
        let looks = std::thread::Builder::new().name("derm-project".into());
        let looks = looks.spawn(move || {
            let files = || files(&words, &env);
            let taken = look(&files, &is_over, &|| taken(&words, &env))?;
            exec::end(agent, GRACE);
            Some(taken)
        });
        let go_on = format!(
            "go on with `derm run {} -- {resume}`{}",
            a.harness.id,
            super::or_ungated(a, acp)
        );
        let looks = looks.ok()?;
        Some(Watch { over, looks, go_on })
    }

    /// The chat is over: why derm ended it, if it did, and what to do.
    pub fn end(self) -> Option<(String, String)> {
        self.over.store(true, Ordering::SeqCst);
        self.looks.thread().unpark();
        let taken = self.looks.join().ok()??;
        Some((taken.why, format!("{} and {}", taken.fix, self.go_on)))
    }
}

/// Looks at `files` until the chat `is_over`, or until they take derm's gate away by
/// `taken`, at a second look too: the first may have met one that was half written.
fn look(
    files: &dyn Fn() -> Vec<PathBuf>,
    is_over: &AtomicBool,
    taken: &dyn Fn() -> Option<Taken>,
) -> Option<Taken> {
    let mut seen = None;
    let mut again = false;
    while !is_over.load(Ordering::SeqCst) {
        let now = prints(files());
        let pause = EVERY * (1 + now.len() / MANY) as u32;
        if seen.as_ref() != Some(&now) || again {
            seen = Some(now);
            let taken = taken().filter(|taken| taken.sure != Sure::NotYet);
            if again && taken.is_some() {
                return taken;
            }
            again = taken.is_some();
        }
        std::thread::park_timeout(pause);
    }
    None
}

/// A file, if it is there its length, and when it changed last.
type Print = (PathBuf, Option<(u64, Option<SystemTime>)>);

fn prints(files: Vec<PathBuf>) -> Vec<Print> {
    let print = |file: PathBuf| {
        let meta = std::fs::metadata(&file).ok();
        (file, meta.map(|meta| (meta.len(), meta.modified().ok())))
    };
    files.into_iter().map(print).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `look` finds in a file that says `text` for the first look and `later`
    /// from the second on.
    fn found(name: &str, text: &str, later: &str) -> Option<String> {
        let file = std::env::temp_dir().join(format!("derm-look-{name}-{}", std::process::id()));
        std::fs::write(&file, text).unwrap();
        let over = AtomicBool::new(false);
        let looks = std::cell::Cell::new(0);
        let taken = || {
            let said = std::fs::read_to_string(&file).unwrap();
            looks.set(looks.get() + 1);
            std::fs::write(&file, later).unwrap();
            over.store(looks.get() > 2, Ordering::SeqCst);
            (said != "on").then(|| Taken {
                sure: if said == "half" {
                    Sure::NotYet
                } else {
                    Sure::Is
                },
                why: said,
                fix: "",
            })
        };
        let found = look(&|| vec![file.clone()], &over, &taken).map(|taken| taken.why);
        std::fs::remove_file(&file).unwrap();
        found
    }

    #[test]
    fn a_chat_ends_at_the_second_look_that_finds_the_gate_off() {
        assert_eq!(found("off", "off", "off").as_deref(), Some("off"));
        assert_eq!(found("late", "on", "off!").as_deref(), Some("off!"));
        assert_eq!(found("back", "off", "on"), None);
        assert_eq!(found("written", "half", "off").as_deref(), Some("off"));
        assert_eq!(found("half", "half", "half"), None);
    }

    /// A chat that nothing happens in costs a look at its files' data five times a second.
    #[test]
    fn a_file_that_stays_as_it_is_is_read_once() {
        let file = std::env::temp_dir().join(format!("derm-look-same-{}", std::process::id()));
        std::fs::write(&file, "on").unwrap();
        let over = Arc::new(AtomicBool::new(false));
        let ends = over.clone();
        let chat = std::thread::spawn(move || {
            std::thread::sleep(EVERY * 6);
            ends.store(true, Ordering::SeqCst);
        });
        let looks = std::cell::Cell::new(0);
        let found = look(&|| vec![file.clone()], &over, &|| {
            looks.set(looks.get() + 1);
            None
        });
        chat.join().unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(found.is_none());
        assert_eq!(looks.get(), 1);
    }
}
