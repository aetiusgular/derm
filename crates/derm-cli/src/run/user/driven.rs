//! G2b PA-1 (design `lane_3_g2b_design.md` section 3.1): the refusals of a
//! chat a program drives on an agent account, read the same way on Linux
//! (`chat.rs`) and macOS (`macos::wire`). One copy, so the two readings
//! cannot drift (PA-1's rejected alternative).
//!
//! The words are G4's (`opt/g4-b-main` `89af9093` and `7f59005b`, merged to
//! main by `e483121d`): C47 for Codex's driver words, the Remote Control
//! words (finding B of the lane 4 review), and C48's reason for a driven
//! Claude Code chat. Each word of the person's own is read, past a `--`
//! too ([`crate::run::own_driven`]).

/// C47: the refusal of one of Codex's words that let another program drive it.
pub(crate) fn no_codex_driver(word: &str) -> String {
    format!("{word} lets another program drive Codex, which is not supported on an agent account yet. Run Codex in a terminal. Without an account, a program that drives Codex can turn derm's gate off, save a sign-in that later Codex chats use and write .env in your Codex home, which every later Codex start reads. If {word} is part of your prompt, put the prompt in quotes with other words; not starting the harness")
}

/// Finding B of the lane 4 review (G4): the refusal of Claude Code's Remote
/// Control words on an account.
pub(crate) fn no_remote_control(word: &str) -> String {
    format!("{word} turns on Claude Code's Remote Control, which lets claude.ai or the Claude app drive the chat; that is not supported on an agent account. Run Claude Code in a terminal without it. If {word} is part of your prompt, put the prompt in quotes with other words; not starting the harness")
}

/// C48 (Tony's (b), 12 Dec): why a driven Claude Code chat does not start on
/// an agent account. An organization's settings from claude.ai outrank any
/// carrier derm has (root's policy file on Linux; macOS has none, design
/// section 5), and a driven chat has none of derm's hooks on its line.
pub(crate) const CLAUDE_DRIVEN: &str = "derm cannot tell whether this account's Claude Code sign-in is a Team or Enterprise one, whose organization's settings would outrank derm's gate, so a program cannot drive a Claude Code chat on an agent account. Run Claude Code in a terminal. Without an account, a program that drives Claude Code can turn derm's gate off and answer its permission asks, so the chat can change settings and hooks that later Claude Code chats read; not starting the harness";
