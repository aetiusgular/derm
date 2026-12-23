//! macOS agent accounts (plan step B; `plans/parallel/acctB_base.md`).
//! Declared by the B base. `install/` is lane B2's; the rest of this folder
//! is lane B3's (sign-ins on macOS, contract C10): `signin.rs` the store,
//! the root step's line and the sign-in's environment; `cli.rs` `derm agents
//! add|list|login|status|logout` on macOS, through a host integration wires
//! (`plans/parallel/acctB_B3.md`, Part 2, requests).

/// G2a line 4: macOS ACLs, deny entries only (`harness_pins`'s checks).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod acl;
pub(crate) mod cli;
/// G2a line 4: the harnesses' pinned root copies, the check of an installed
/// copy and the installer's bounded copy (`take`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod harness_pins;
pub(crate) mod install;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod off;
/// G2b stage 3, lane P-C: Pi's root copies (Pi 1.6.0, its re-signed node,
/// derm-pi and the wrapper), their check and the installer's step.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod pi_copies;
pub(crate) mod signin;

#[cfg(all(test, unix))]
mod tests;
