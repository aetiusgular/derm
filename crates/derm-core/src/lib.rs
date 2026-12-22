//! Shared types for the toolkit layer. Owned by lane B (wave 1); lane C and
//! lane D read it. The contracts these types follow are in `contracts/`:
//! `policy.md` and `policy.schema.json` for `policy`, `daemon-protocol.md`
//! for `event` and `token`.
//!
//! Session 0 wrote the types, the tool-name normalizer and the reject-list
//! token table, because the contract fixture tests them. The policy matcher
//! (`policy::evaluate`) is a stub that answers `Ask`; lane B fills it against
//! `contracts/fixtures/policy/cases.json`.

// Wave 5 lane W: command rules (contracts/policy.md section 7).
pub mod argv;
// Wave 6 (the wave 6 base): the chain v2 line format, `contracts/events.md`
// section 6.4, which lanes 6B and 6E build against.
pub mod audit_chain;
pub mod bound;
pub mod command;
pub mod destructive;
pub mod event;
pub mod harness;
// Wave 5 lane X's seam (the wave 5 base): `policy::evaluate` calls it.
pub mod installs;
// The B base, Revise 5 (contract C12, call C9 (a)): macOS's `kern.proc.pid`
// reader, lane B1's; `peer`'s macOS arm switches to it (integration).
#[cfg(unix)]
pub mod kinfo;
#[cfg(unix)]
pub mod peer;
// Wave 5 lane Z's seam (the wave 5 base): `platform/windows/` is cfg(windows).
pub mod platform;
#[rustfmt::skip]
mod fold_tables;
// The open mode (design of 22 Dec 2026): its own entry point beside
// `policy::evaluate`.
pub mod open;
pub mod policy;
pub mod program_text;
pub mod shell_text;
// Step P's base (20 Nov 2026): the project layer's shared types; mod.rs is
// no lane's, screen.rs lane PD's (contracts/projects.md).
pub mod project;
// The wave 5b base: one redactor and the trusted owners, for `derm hook`.
pub mod owner;
pub mod redact;
pub mod runtime;
pub mod token;
