//! `derm-daemon` (lane B, wave 1): the OTLP receiver, the activity log and
//! the Unix socket server from `contracts/daemon-protocol.md`.
//!
//! The three module folders are copies from the fork (`NOTICE` at the
//! repository root names each source commit and path). Lane B took
//! `activity/` and `otel_receiver/` out of Tauri (each file's header says
//! what changed); `computer_use/` still references `tauri::` and stays
//! behind the `computer-use` feature until lane K wires it in wave 2.
//!
//! - `daemon`: the state and the protocol's ops.
//! - `socket`: the Unix socket server.
//! - `service`: the pid lock, the token and endpoint files, start-up.
//! - `protocol`: the contract's Rust types.

pub mod activity;
pub mod collector;
#[cfg(feature = "computer-use")]
pub mod computer_use;
pub mod otel_receiver;

pub mod daemon;
pub mod protocol;
pub mod service;
pub mod socket;

// Wave 5's folders (the wave 5 base, `plans/parallel_build_tk.md` section
// 7c), empty until their lanes: `join/` and `content/` lane S, `installs/`
// lane X, `platform/windows/` lane Z. `approver/` (lane V) is a child of
// `daemon`, declared there.
pub mod content;
pub mod installs;
pub mod join;
pub mod platform;
// Wave 6 (the wave 6 base): `taint/`, lane 6D's, empty until the lane.
pub mod taint;
// Step P (the base, 20 Nov 2026): `project/`, lane PE's.
pub mod project;
/// The tools behind `derm mcp`.
pub mod tools;

/// Where the daemon's socket lives, per OS (contract, section 1). The
/// function only computes the path; it creates nothing. On Linux the folder
/// is `$XDG_RUNTIME_DIR`, else a private `/run/user/<uid>`, else
/// `~/.derm/run` (`derm_core::runtime`; release check RC6).
pub fn socket_path() -> Option<std::path::PathBuf> {
    derm_core::runtime::socket_path()
}

#[cfg(test)]
mod tests {
    #[test]
    fn socket_path_ends_with_derm_daemon_sock() {
        let p = super::socket_path().expect("HOME or XDG_RUNTIME_DIR is set in tests");
        assert!(p.ends_with("derm/daemon.sock"), "{}", p.display());
    }
}
