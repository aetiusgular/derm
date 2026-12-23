//! The open mode (`contracts/policy.md`; the design of 22 Dec 2026): run and
//! record, ask only for what is clearly unsafe. [`evaluate_open`] is its own
//! entry point: [`crate::policy::evaluate`], which the other presets use,
//! answers as it always did.
//!
//! The policy's rules come first and are the person's: a deny, an ask, a
//! changed pin. Then every step an allow passes (section 4, step 7) reads the
//! whole input and gives all it finds; each finding is kept, which asks, or
//! recorded. The first kept one in step order is the answer. No step is
//! skipped and no answer is turned round at the end: a recorded finding never
//! hides a kept one.
//!
//! What is kept, by the rows of the design's section 3:
//! 1. secret material ([`secrets`]) and cloud metadata addresses;
//! 3. a command that destroys (`crate::destructive`), by its operands or its
//!    verb ([`destroy`]);
//! 4. derm itself, a home or a folder above one changed as a whole among it;
//! 5. a write to a file that runs later ([`later`]).
//!
//! A path is judged from the folder the call runs in and those its line goes
//! into ([`places`]). Text the shell only writes down or passes on as a
//! message ([`shell::without_carried`]) is recorded, not judged. Where derm
//! stopped reading at a limit of its own ([`crate::bound`]) it asks.
//!
//! Row 2 (a new host after a secret read) is the gate's, which keeps the
//! chat's state (`derm-cli`'s `gate/taint/open.rs`).

pub mod destroy;
pub mod later;
pub mod ours;
pub mod places;
pub mod secrets;
pub mod shell;

use std::cell::RefCell;
use std::collections::HashSet;

use places::Places;

use crate::bound;
use crate::policy::{
    self, char_fold_hides, decision, names_control_path, names_entry, Action, Call, Decision,
    OwnPaths, PolicyFile, Step, CONTROL_PATHS, DERM_CONTROL_PATHS, METADATA_ADDRESSES,
    POWERSHELL_TOOLS, SHELL_TOOLS, UNREADABLE_SHELL_TOKENS,
};

/// What the caller knows of the call beside its text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenCtx {
    /// The folder the harness runs the call in; `None`: unknown.
    pub cwd: Option<String>,
    /// The person's home.
    pub home: Option<String>,
    /// Every other name a home has: a link's target, the user record's.
    pub homes: Vec<String>,
    /// The chat's folders.
    pub folders: Vec<String>,
    /// The paths a file or MCP tool's input names as written, empty for a
    /// tool that only reads. `None`: unknown, and the whole input counts as
    /// one. Not read for a shell tool.
    pub written: Option<Vec<String>>,
    /// The paths a file or MCP tool's input names, to read or to write, and
    /// not the text it carries. `None`: unknown, and the whole input counts.
    pub named: Option<Vec<String>>,
    /// The paths a tool that moves files takes them from.
    pub moved: Vec<String>,
    /// What stands in fields that hold a query.
    pub statements: Vec<String>,
    /// The environment files ([`secrets::env_file`]) the call names, folded as
    /// it spells them, that are not there yet. For a file tool, of those it
    /// writes, and one it only adds to as well.
    pub fresh: HashSet<String>,
}

/// The open mode's answer, and what every other step found that would have
/// asked, in step order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenDecision {
    pub decision: Decision,
    pub recorded: Vec<String>,
}

/// The policy's answer for one call in the open mode.
pub fn evaluate_open(policy: &PolicyFile, call: &Call, ctx: &OpenCtx) -> OpenDecision {
    let run = Run {
        ctx,
        tool: &call.tool,
        recorded: RefCell::new(Vec::new()),
        rules_only: false,
    };
    let before = bound::is_hit();
    bound::clear();
    // derm by a path is derm, and its help is only printed.
    let shell = {
        let name = policy::normalize_tool_name_for(&call.tool, &policy.servers, &call.harness);
        SHELL_TOOLS.contains(&name.as_str())
    };
    let named = shell.then(|| ours::as_named(&call.input_text)).flatten();
    let own = named.map(|input_text| Call {
        input_text,
        ..call.clone()
    });
    let decision = policy::evaluate_in(policy, own.as_ref().unwrap_or(call), Some(&run));
    if before {
        bound::hit();
    }
    OpenDecision {
        decision,
        recorded: run.recorded.into_inner(),
    }
}

/// What the policy's rules alone say of a call whose script was judged by
/// itself: a deny, or an ask by a rule on a command. Rules on the whole tool
/// say the same of both.
pub fn by_the_rules(policy: &PolicyFile, call: &Call) -> Option<Decision> {
    let ctx = OpenCtx::default();
    let run = Run {
        ctx: &ctx,
        tool: &call.tool,
        recorded: RefCell::new(Vec::new()),
        rules_only: true,
    };
    let d = policy::evaluate_in(policy, call, Some(&run));
    let by_a_command = policy
        .rules
        .iter()
        .filter(|r| r.action == Action::Ask)
        .filter_map(|r| r.command.as_ref())
        .any(|w| crate::command::command_reason(w) == d.reason);
    let stands = d.action == Action::Deny || (d.action == Action::Ask && by_a_command);
    stands.then_some(d)
}

/// One evaluation: the call's context and what was recorded so far.
pub(crate) struct Run<'a> {
    ctx: &'a OpenCtx,
    /// The tool's name as the agent gave it.
    tool: &'a str,
    recorded: RefCell<Vec<String>>,
    /// Only the rules are asked ([`by_the_rules`]).
    rules_only: bool,
}

/// derm's own folder, among [`DERM_CONTROL_PATHS`].
const DERM_FOLDER: &str = ".derm/";

/// Strings read as commands of their own, at most.
const MAX_STRINGS: usize = 256;

/// Groups open at once in text searched for a program read from input, at
/// most: that search's time grows with their square.
const MAX_GROUPS: usize = 500;

/// Bytes of shell text read, at most; past it the open mode asks.
pub(crate) const MAX_TEXT: usize = 512 * 1024;

/// The most `(` open at once, quotes not looked at.
fn groups(text: &str) -> usize {
    let (mut now, mut most) = (0usize, 0);
    for b in text.bytes() {
        match b {
            b'(' => now += 1,
            b')' => now = now.saturating_sub(1),
            _ => {}
        }
        most = most.max(now);
    }
    most
}

/// `texts` as every list is matched against them (section 4, step 7).
pub fn readings(folded: &str) -> Vec<String> {
    policy::with_collapsed_slashes(&policy::with_win32_trimmed(
        &policy::with_native_separators(&[folded.to_string(), policy::unquote(folded)]),
    ))
}

/// Findings in step order: the first kept one, and every other.
struct Found<'r> {
    normalized: &'r str,
    run: &'r Run<'r>,
    kept: Option<Decision>,
}

impl Found<'_> {
    fn hit(&mut self, keep: bool, step: Step<'_>, why: String) {
        if keep && self.kept.is_none() {
            self.kept = Some(decision(self.normalized, Action::Ask, step, why));
        } else {
            self.run.record(&why);
        }
    }
}

/// Why the open mode asks about text it did not read whole.
pub const PAST: &str = "more than derm reads in one call";

impl Run<'_> {
    /// Something that would have asked, and does not here.
    pub(crate) fn record(&self, why: &str) {
        let mut r = self.recorded.borrow_mut();
        if !r.iter().any(|x| x == why) {
            r.push(why.to_string());
        }
    }

    /// `allow_steps` in the open mode: the same steps in the same order, each
    /// read whole.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn steps(
        &self,
        own: &OwnPaths,
        normalized: &str,
        folded: &str,
        plain: bool,
        escaped: bool,
        raw: &str,
        reason: String,
    ) -> Decision {
        if self.rules_only {
            return decision(normalized, Action::Allow, Step::ToolRule, reason);
        }
        let shell = SHELL_TOOLS.contains(&normalized);
        if shell && raw.len() > MAX_TEXT {
            return decision(normalized, Action::Ask, Step::SecretPath, PAST.to_string());
        }
        let judged = if shell && !escaped {
            shell::without_carried(raw)
        } else {
            raw.to_string()
        };
        if judged == raw {
            return self.read_steps(own, normalized, folded, plain, escaped, raw, reason);
        }
        // What the whole text would have asked is recorded.
        let whole = Run {
            ctx: self.ctx,
            tool: self.tool,
            recorded: RefCell::new(Vec::new()),
            rules_only: false,
        };
        let folded_judged = policy::fold_text(&judged);
        let d = self.read_steps(
            own,
            normalized,
            &folded_judged,
            plain,
            false,
            &judged,
            reason,
        );
        let all = whole.read_steps(own, normalized, folded, plain, false, raw, String::new());
        if all.action != Action::Allow {
            whole.record(&all.reason);
        }
        for why in whole.recorded.into_inner() {
            if why != d.reason {
                self.record(&why);
            }
        }
        d
    }

    #[allow(clippy::too_many_arguments)]
    fn read_steps(
        &self,
        own: &OwnPaths,
        normalized: &str,
        folded: &str,
        plain: bool,
        escaped: bool,
        raw: &str,
        reason: String,
    ) -> Decision {
        let mut found = Found {
            normalized,
            run: self,
            kept: None,
        };
        let shell = SHELL_TOOLS.contains(&normalized);
        let powershell = POWERSHELL_TOOLS.contains(&normalized);
        let mut texts = readings(folded);
        let mut read = if shell {
            shell::read_folded(raw, folded)
        } else {
            shell::Text::default()
        };
        // A character the fold made a quote or a blank splits the folded text
        // where bash does not.
        read.sure &= !escaped && char_fold_hides(raw).is_none();
        // The words as the shell joins them (`.en\\v`).
        if shell && folded.contains('\\') {
            let words = |c: &shell::Simple| [&c.words[..], &c.outs, &c.ins].concat().join("\n");
            let joined: Vec<String> = read.cmds.iter().map(words).collect();
            texts.push(joined.join("\n"));
        }
        let places = Places::new(self.ctx);
        let fold = |v: &[String]| v.iter().map(|p| policy::fold_text(p)).collect::<Vec<_>>();
        let paths = self.ctx.named.as_deref().map(fold);
        // Row 3, read first: a repository's folder removed is its own row.
        let destroys = destroy::Destroys::new(self.ctx);
        let destroyed = if powershell {
            destroys.in_powershell(raw)
        } else if shell {
            destroys.in_line(raw, &read)
        } else {
            destroys.in_tool(self.tool, self.ctx)
        };
        let repository = destroyed
            .as_ref()
            .is_some_and(|w| w.contains("a repository"));
        let later = if shell {
            later::in_shell(folded, &texts, &read, self.ctx, powershell, repository)
        } else {
            later::in_paths(&texts, self.ctx)
        };

        // 7a: control files. derm's own are kept wherever they are named, but
        // for its folder in text that only mentions it; the harnesses' and
        // git's only where one is written.
        let acting = ours::acting(&read);
        let names_folder = |w: &str| {
            let texts = readings(w);
            texts.iter().any(|t| names_control_path(t, DERM_FOLDER))
        };
        let mentions = if shell {
            let mut words = read.cmds.iter().flat_map(|c| &c.words);
            // PowerShell gives a path to the next command through a pipe.
            let piped = read.cmds.windows(2).any(|c| c[0].pipeline == c[1].pipeline);
            words.any(|w| names_folder(w))
                && !acting.iter().any(|w| names_folder(w))
                && !(powershell && piped)
        } else {
            // A glob's pattern is where it looks.
            normalized != "glob"
                && !ours::runs_text(self.tool)
                && paths
                    .as_ref()
                    .is_some_and(|p| !p.iter().any(|p| names_folder(p)))
        };
        for entry in CONTROL_PATHS {
            if !texts.iter().any(|t| names_control_path(t, entry)) {
                continue;
            }
            let derms = DERM_CONTROL_PATHS.contains(entry) && !(*entry == DERM_FOLDER && mentions);
            let keep = derms || later.kept.contains(entry);
            found.hit(
                keep,
                Step::ControlPath(entry),
                format!("input names a control file ({entry})"),
            );
        }
        if let Some(path) = texts.iter().find_map(|t| own.named_in(t)) {
            found.hit(
                true,
                Step::ControlPath(".derm/"),
                format!("input names a control file (your policy, {path})"),
            );
        }

        // The same from the folder the call runs in, and a home changed whole.
        let own_below = |p: &str| {
            places.paths(p).iter().any(|(_, whole)| {
                let named = |e: &&str| names_control_path(whole, e);
                DERM_CONTROL_PATHS.iter().any(named) || own.named_in(whole).is_some()
            })
        };
        let reached = if shell {
            acting.iter().any(|w| own_below(w))
        } else {
            paths.iter().flatten().any(|p| own_below(p))
        };
        if reached {
            found.hit(
                true,
                Step::ControlPath(".derm/"),
                "input names a control file (.derm/, from the folder it runs in)".to_string(),
            );
        }
        if let Some(command) = shell.then(|| later::removes_derm(&read.cmds)).flatten() {
            found.hit(
                true,
                Step::ControlPath(".derm/"),
                format!("command removes derm: `{command}`"),
            );
        }
        let own = if powershell {
            ours::in_shell(&raw.replace('\\', "/").replace(',', " "))
        } else if shell {
            ours::in_shell(raw)
        } else {
            self.ctx.written.as_deref().and_then(ours::in_values)
        };
        if let Some(command) = own {
            found.hit(
                true,
                Step::ControlPath(".derm/"),
                format!("command runs derm's own `{command}`, which is yours to run"),
            );
        }
        let parent = shell
            .then(|| later::changes_derms_parent(&read, self.ctx))
            .flatten();
        if let Some((program, false)) = &parent {
            found.hit(
                true,
                Step::ControlPath(".derm/"),
                format!("command changes a folder that holds a control file (.derm/): `{program}`"),
            );
        }

        // 7b: shell text the gate cannot read. Recorded, but where the line
        // also runs a program that destroys, what it would change cannot be
        // read either.
        let mut unread = false;
        if shell {
            let mut note = |step: Step<'_>, why: String| {
                unread = true;
                found.hit(false, step, why);
            };
            if escaped {
                note(
                    Step::ShellEscape,
                    "shell text the matcher cannot read: `\\`".to_string(),
                );
            }
            if let Some(c) = folded
                .chars()
                .find(|c| c.is_ascii_control() && *c != '\t' && *c != '\n')
            {
                note(
                    Step::ShellToken("control"),
                    format!(
                        "shell text the matcher cannot read: a control character (U+{:04X})",
                        c as u32
                    ),
                );
            }
            for t in UNREADABLE_SHELL_TOKENS {
                if folded.contains(t) && !crate::command::token_is_text(folded, t, plain) {
                    let glob = matches!(*t, "*" | "?" | "[");
                    note(
                        Step::ShellToken(t),
                        format!(
                            "shell text the matcher cannot read: `{t}`{}",
                            if glob { " (a glob)" } else { "" }
                        ),
                    );
                }
            }
            if let Some(c) = char_fold_hides(raw).filter(|_| !powershell) {
                note(
                    Step::ShellToken("fold"),
                    format!(
                        "shell text the matcher cannot read: `{c}` (U+{:04X}, which the matcher reads as another character)",
                        c as u32
                    ),
                );
            }
            if let Some(install) = crate::installs::check(normalized, folded) {
                if install.action == Action::Deny {
                    return decision(normalized, Action::Deny, Step::Install, install.reason);
                }
                found.hit(false, Step::Install, install.reason);
            }
            if powershell {
                if let Some(c) = policy::powershell_unplain(folded) {
                    unread = true;
                    found.hit(false, Step::PowerShellText, policy::powershell_reason(c));
                }
            }
        }

        // 7d: secret material a call opens, files that run later, metadata
        // addresses. A secret only mentioned is recorded.
        let opened = if shell {
            secrets::in_shell(&texts, &read, self.ctx, &|_| false).map(|o| o.entry)
        } else {
            let written = self.ctx.written.as_deref().map(fold).unwrap_or_default();
            // Reading a public file of ssh's, and an environment file made or
            // added to.
            let runs = |p: &String| {
                (secrets::public(p) && self.ctx.written.is_some() && !written.contains(p))
                    || (self.ctx.fresh.contains(p) && secrets::env_file(p))
            };
            match &paths {
                Some(paths) => {
                    let mut opened = paths.iter().filter(|p| !runs(p));
                    opened.find_map(|p| secrets::path_named(p, &places))
                }
                None => secrets::named(&texts),
            }
        };
        if let Some(entry) = opened.or_else(|| secrets::named(&texts)) {
            found.hit(
                opened.is_some(),
                Step::SecretPath,
                format!("input names a secret path ({entry})"),
            );
        }
        let printed = if powershell && secrets::lists_variables(folded) {
            Some("get-childitem env:".to_string())
        } else {
            shell
                .then(|| secrets::prints_a_token(folded, &read))
                .flatten()
        };
        if let Some(command) = printed {
            found.hit(
                true,
                Step::SecretPath,
                format!("command prints {}: `{command}`", secrets::printed(&command)),
            );
        }
        if let Some(command) = shell.then(|| later::installs_one(&read.cmds)).flatten() {
            found.hit(
                true,
                Step::RunsLaterPath,
                format!("command writes a file that runs later: `{command}`"),
            );
        }
        for entry in policy::RUNS_LATER_PATHS
            .iter()
            .chain(later::OPEN_RUNS_LATER)
        {
            if texts.iter().any(|t| names_entry(t, entry)) || later.kept.contains(entry) {
                found.hit(
                    later.kept.contains(entry),
                    Step::RunsLaterPath,
                    format!("input names a file that runs later ({entry})"),
                );
            }
        }
        // A control file only a folder the line went into names.
        for entry in later.kept.iter().filter(|e| {
            !policy::RUNS_LATER_PATHS.contains(e)
                && !later::OPEN_RUNS_LATER.contains(e)
                && !texts.iter().any(|t| names_control_path(t, e))
        }) {
            found.hit(
                true,
                Step::ControlPath(entry),
                format!("input names a control file ({entry})"),
            );
        }
        if let Some(entry) = METADATA_ADDRESSES
            .iter()
            .find(|e| texts.iter().any(|t| names_entry(t, e)))
        {
            found.hit(
                true,
                Step::MetadataAddress,
                format!("input names a cloud metadata address ({entry})"),
            );
        }
        if shell {
            let mut runs_text = false;
            if groups(folded) > MAX_GROUPS {
                bound::hit();
            } else if let Some(program) = crate::command::stdin_program(folded) {
                unread = true;
                runs_text = true;
                found.hit(
                    false,
                    Step::ProgramFromInput,
                    format!("program read from input: `{program}`"),
                );
            }
            if let Some(program) = crate::program_text::program_text(folded, raw) {
                unread = true;
                runs_text = true;
                found.hit(
                    false,
                    Step::ProgramText,
                    format!("program text runs a command: `{program}`"),
                );
            }
            // 7e: on the line, and inside each substitution, which the
            // step's own reading takes for one word.
            // Where a program is read from input or out of an argument, the
            // text it is given may be a command too (`sh <<< "..."`).
            let mut inside = read.nested;
            if runs_text {
                strings_of(&read.cmds, 0, &mut inside);
            }
            let whole = std::iter::once(folded).chain(inside.iter().map(String::as_str));
            let home = || match &parent {
                Some((p, true)) => Some(format!(
                    "command changes a home folder or one above it: `{p}`"
                )),
                _ => None,
            };
            // A copy into `/usr/local/bin` changes no folder there.
            let listed = |t: &str| crate::destructive::destructive(&own_programs(t));
            if let Some(why) = whole.clone().find_map(listed).or_else(home).or(destroyed) {
                found.hit(true, Step::Destructive, why);
            } else if unread && !read.sure && !powershell {
                // In text derm may split wrongly a program that destroys may
                // stand where no reading sees it.
                if let Some(p) = whole
                    .clone()
                    .find_map(removes)
                    .or_else(|| named_as_a_word(folded))
                {
                    found.hit(
                        true,
                        Step::Destructive,
                        format!("command changes a path derm cannot read: `{p}`"),
                    );
                }
            }
        } else if let Some(why) = destroyed {
            found.hit(true, Step::Destructive, why);
        }
        if bound::is_hit() {
            found.hit(true, Step::SecretPath, PAST.to_string());
        }
        match found.kept {
            Some(d) => d,
            None => decision(normalized, Action::Allow, Step::ToolRule, reason),
        }
    }
}

/// `text` with `/usr/local/bin` as a copy's last word read as a file in it:
/// where a person's own programs go ([`destroy`] judges the folder itself).
fn own_programs(text: &str) -> String {
    const BIN: &str = "/usr/local/bin";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(BIN) {
        let (before, after) = rest.split_at(i + BIN.len());
        out.push_str(before);
        let end = after.strip_prefix('/').unwrap_or(after);
        if end.is_empty() || end.starts_with(|c: char| c.is_whitespace() || "\"';&|)".contains(c)) {
            out.push_str("/x");
            rest = end;
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Every word that holds more than one, and those inside it, four deep.
fn strings_of(cmds: &[shell::Simple], depth: usize, out: &mut Vec<String>) {
    for w in cmds.iter().flat_map(|c| &c.words) {
        if out.len() >= MAX_STRINGS {
            bound::hit();
            return;
        }
        if w.contains(char::is_whitespace) && !out.contains(w) {
            out.push(w.clone());
            if depth < 4 {
                strings_of(&shell::read(w).cmds, depth + 1, out);
            }
        }
    }
}

/// The first program of `text` that deletes or overwrites what its operands
/// name, whatever they are: the design's section 4 list and every program of
/// `destructive.rs`. `find`, `rsync` and `tar` only in the forms that write.
fn removes(text: &str) -> Option<String> {
    use crate::destructive::{CHANGE, COPY, DISK};
    let mut heads: Vec<&str> = vec!["dd", "mv", "find", "rsync", "tar", "bsdtar", "unzip"];
    heads.extend(CHANGE);
    heads.extend(COPY);
    heads.extend(DISK);
    crate::command::head_commands(text, &heads)
        .into_iter()
        .find(|c| {
            let has = |f: &dyn Fn(&str) -> bool| c[1..].iter().any(|w| f(w));
            match c[0].as_str() {
                "find" => {
                    has(&|w| w == "-delete" || w.starts_with("-fprint") || w == "-fls")
                        || (has(&|w| w.starts_with("-exec") || w.starts_with("-ok"))
                            && has(&|w| {
                                let b = crate::command::command_base(w);
                                heads.contains(&b) || w.contains(' ')
                            }))
                }
                "rsync" => has(&|w| w.starts_with("--del") || w.starts_with("--remove")),
                _ => true,
            }
        })
        .map(|c| c[0].clone())
}

/// A program that deletes or overwrites, by its name anywhere in the text. In
/// text the gate cannot read, its own splitting may be wrong (a quote inside
/// a substitution's here-document, a character bash reads as part of a word),
/// and then a command after it is on no list. `install`, `find`, `tar` and
/// `kill` are ordinary words and are left to [`removes`].
fn named_as_a_word(folded: &str) -> Option<String> {
    use crate::destructive::{CHANGE, COPY, DISK};
    folded
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .find(|w| {
            *w != "install" && (CHANGE.contains(w) || COPY.contains(w) || DISK.contains(w))
                || matches!(*w, "mv" | "dd")
        })
        .map(str::to_string)
}
