//! macOS agent accounts (plan step B; `plans/parallel/acctB_base.md`).
//! Declared by the B base. `install/` is lane B2's; the rest of this folder
//! is lane B3's (sign-ins on macOS, contract C10): `signin.rs` the store,
//! the root step's line and the sign-in's environment; `cli.rs` `derm agents
//! add|list|login|status|logout` on macOS, through a host integration wires
//! (`plans/parallel/acctB_B3.md`, Part 2, requests).

pub(crate) mod cli;
pub(crate) mod install;
pub(crate) mod signin;

#[cfg(all(test, unix))]
mod tests;
