//! Looks at a project while a chat runs there, for an agent that may still take up what
//! takes derm's gate away, and ends the chat then.
//!
//! Gemini CLI reads its settings when it starts, and it starts itself again within the
//! chat after a change of its settings, its sign-in or the trust in a folder. A project's
//! file that came in meanwhile, by `git pull` say, counts from then on (0.74.1; run). A
//! chat that goes on until then with `/clear` or the next prompt keeps the gate.
//! OpenClaude takes up its settings within a second or two, their variables too, and
//! Copilot CLI with `/clear`, or once the chat goes into a new worktree. Command Code does
//! with a new session too (read). Claude Code reads its settings again while it runs, so
//! derm looks after their variables. Qwen Code 0.31.0 takes up no hook and no variable
//! while it runs; derm ends its chat as the next one would not start.
//!
//! derm goes by the same rule as at the start, and looks into the files again only once one
//! has changed. One that is no JSON does not end a chat, since you may be writing it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use super::variables::When;
use super::{claude_code, command_code, copilot_cli, gemini, openclaude, qwen_code, Sure, Taken};
use crate::run::args::Args;
use crate::run::exec;
use crate::watch::status::Env;

/// How often derm looks at the project's own settings, and at other files where that is
/// quick.
const EVERY: Duration = Duration::from_millis(200);
/// The longest pause between two looks at other files, which can be many. Each is up to
/// `SHARE` times as long as the look before it, so that derm takes little of the processor
/// in a large project.
const LONGEST: Duration = Duration::from_secs(5);
const SHARE: u32 = 50;

/// A chat that derm looks after.
pub struct Watch {
    over: Arc<AtomicBool>,
    looks: Vec<JoinHandle<Option<Taken>>>,
    /// How to go on with the chat.
    go_on: String,
}

impl Watch {
    /// Looks after the chat that `a` starts in `cwd`, by `derm acp` where `acp`. Its agent
    /// has the process id `agent`. `None` for an agent that takes up nothing of the kind
    /// while it runs.
    pub fn start(a: &Args, cwd: &Path, acp: bool, agent: u32) -> Option<Watch> {
        let mut env = Env::real();
        env.cwd = Some(super::project(a, cwd));
        let words = a.rest.clone();
        let (looks, resume): (Vec<Look>, &str) = match a.harness.id {
            _ if a.ungated => return None,
            "claude-code" => {
                let taken = |env: &Env| claude_code::in_variables(env, true);
                (
                    vec![Look::new(EVERY, claude_code::files, taken)],
                    "--continue",
                )
            }
            "command-code" => {
                let before = command_code::off_before(&words, &env);
                let in_others = move |env: &Env| command_code::taken_since(&before, env);
                let own = Look::new(EVERY, command_code::files, command_code::taken_here);
                let others = Look::new(LONGEST, command_code::files_of_others, in_others);
                (vec![own, others], "--continue")
            }
            "copilot-cli" => {
                let before = copilot_cli::off_before(&words, &env);
                let in_others = move |env: &Env| copilot_cli::taken_since(&before, env);
                let own = Look::new(EVERY, copilot_cli::files, copilot_cli::taken_here);
                let others = Look::new(LONGEST, copilot_cli::files_of_others, in_others);
                (vec![own, others], "--continue")
            }
            "gemini" => {
                let of = words.clone();
                let files = move |env: &Env| gemini::files(&of, env);
                let taken = move |env: &Env| gemini::taken(&words, env, When::Chat);
                (vec![Look::new(EVERY, files, taken)], "--resume latest")
            }
            "openclaude" => {
                // With your own gate off there is nothing to look after.
                let for_all = openclaude::is_yours_for_all(&words, &env)?;
                use openclaude::Which;
                let kinds = [
                    (Which::Settings, EVERY),
                    (Which::Trees, LONGEST),
                    (Which::Notes, LONGEST),
                ];
                let looks = kinds.map(|(which, longest)| {
                    let (all, of) = (words.clone(), words.clone());
                    let files = move |env: &Env| openclaude::files(which, &all, env);
                    let taken = move |env: &Env| openclaude::taken_since(which, &of, env, for_all);
                    Look::new(longest, files, taken)
                });
                (looks.into(), "--continue")
            }
            "qwen-code" => (
                vec![Look::new(EVERY, qwen_code::files, |env: &Env| {
                    qwen_code::taken(env, When::Chat)
                })],
                "--continue",
            ),
            _ => return None,
        };
        let over = Arc::new(AtomicBool::new(false));
        let start = |of: Look| {
            let (is_over, env) = (over.clone(), env.clone());
            let named = std::thread::Builder::new().name("derm-project".into());
            let thread = named.spawn(move || {
                let taken = look(
                    &|| (of.files)(&env),
                    &is_over,
                    &|| (of.taken)(&env),
                    of.longest,
                )?;
                exec::end(agent);
                Some(taken)
            });
            thread.ok()
        };
        let looks = looks.into_iter().filter_map(start).collect();
        let go_on = format!(
            "go on with `derm run {} -- {resume}`{}",
            a.harness.id,
            super::or_ungated(a, acp)
        );
        Some(Watch { over, looks, go_on })
    }

    /// The chat is over: why derm ended it, if it did, and what to do.
    pub fn end(self) -> Option<(String, String)> {
        self.over.store(true, Ordering::SeqCst);
        self.looks.iter().for_each(|look| look.thread().unpark());
        // All of them, so that none ends a program after this.
        let found = self.looks.into_iter().map(|look| look.join().ok()?);
        let found: Vec<Option<Taken>> = found.collect();
        let taken = found.into_iter().flatten().next()?;
        Some((taken.why, format!("{} and {}", taken.fix, self.go_on)))
    }
}

type Files = Box<dyn Fn(&Env) -> Vec<PathBuf> + Send>;
type Takes = Box<dyn Fn(&Env) -> Option<Taken> + Send>;

/// Files that derm looks at up to `longest` apart, and what in them takes its gate away.
struct Look {
    longest: Duration,
    files: Files,
    taken: Takes,
}

impl Look {
    fn new(
        longest: Duration,
        files: impl Fn(&Env) -> Vec<PathBuf> + Send + 'static,
        taken: impl Fn(&Env) -> Option<Taken> + Send + 'static,
    ) -> Look {
        Look {
            longest,
            files: Box::new(files),
            taken: Box::new(taken),
        }
    }
}

/// Looks at `files`, up to `longest` apart, until the chat `is_over`, or until they take
/// derm's gate away by `taken`, at a second look too: the first may have met one that was
/// half written.
fn look(
    files: &dyn Fn() -> Vec<PathBuf>,
    is_over: &AtomicBool,
    taken: &dyn Fn() -> Option<Taken>,
    longest: Duration,
) -> Option<Taken> {
    let mut seen = None;
    let mut again = false;
    while !is_over.load(Ordering::SeqCst) {
        let start = Instant::now();
        let now = prints(files());
        let mut pause = (start.elapsed() * SHARE).clamp(EVERY, longest);
        if seen.as_ref() != Some(&now) || again {
            seen = Some(now);
            let taken = taken().filter(|taken| taken.sure != Sure::NotYet);
            if again && taken.is_some() {
                return taken;
            }
            again = taken.is_some();
            if again {
                pause = EVERY;
            }
        }
        std::thread::park_timeout(pause);
    }
    None
}

/// A file, and if it is there its length and when it was last changed.
type Print = (PathBuf, Option<(u64, Option<SystemTime>, Change)>);

/// When the system last changed the file by its own clock, and the file's number. A program
/// can set the other time as it likes, and not this one.
#[cfg(unix)]
type Change = (i64, i64, u64);
#[cfg(unix)]
fn change(meta: &std::fs::Metadata) -> Change {
    use std::os::unix::fs::MetadataExt;
    (meta.ctime(), meta.ctime_nsec(), meta.ino())
}
#[cfg(not(unix))]
type Change = ();
#[cfg(not(unix))]
fn change(_meta: &std::fs::Metadata) -> Change {}

fn prints(files: Vec<PathBuf>) -> Vec<Print> {
    let print = |file: PathBuf| {
        let meta = std::fs::metadata(&file).ok();
        let print = meta.map(|meta| (meta.len(), meta.modified().ok(), change(&meta)));
        (file, print)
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
        let found = look(&|| vec![file.clone()], &over, &taken, EVERY).map(|taken| taken.why);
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
        let taken = || {
            looks.set(looks.get() + 1);
            None
        };
        let found = look(&|| vec![file.clone()], &over, &taken, EVERY);
        chat.join().unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(found.is_none());
        assert_eq!(looks.get(), 1);
    }
}
