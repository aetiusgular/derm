//! Tools of remote MCP servers: the sign-in to one, its keeping and renewal, and the calls.
//!
//! **Who holds a sign-in.** Only this crate's caller, derm's daemon: it is kept as
//! [`Keep`] says, together with the server it is for and the server that gave it, and it
//! goes nowhere else ([`sign_in`]). No error, record or debug print here holds one, nor an
//! address with a code in it: what a server or the SDK says is told in this crate's own
//! words ([`Fault`]).

mod browser;
mod fault;
pub mod identity;
mod keep;
mod server;
mod sign_in;
mod tools;

pub use fault::Fault;
#[cfg(unix)]
pub use keep::Folder;
#[cfg(target_os = "macos")]
pub use keep::Keychain;
pub use keep::{sign_out, there_is, Keep};
pub use server::{known, Server, KNOWN};
pub use sign_in::{sign_in, Signed};
pub use tools::{Called, Remote};

/// To be shown before a first sign-in on a Mac: the keychain gives what is kept to any
/// program that the person allows, and that cannot be taken back.
pub const NEVER_ALLOW: &str = "If your Mac ever asks whether another program may use \
derm's sign-in, press Deny. Never allow \"security\" or any program other than derm. One \
click on Allow gives the sign-in away.";

/// The TLS of every connection: `ring`, as in derm's other crates.
fn tls() {
    // An error says that the process has a provider already.
    let _ = rustls::crypto::ring::default_provider().install_default();
}
