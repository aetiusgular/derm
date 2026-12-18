//! G2b L-F, decision 48 (contract `G2-macos-accounts.md` v4; design
//! `g2b_settings_port_design.md` section 4, "Seam", and R2-L2): the test
//! build's model route for a macOS account chat, so root-macos CI can run a
//! real Claude Code turn against a loopback stand-in model with no sign-in
//! (M10 (ii), M11's `.zshrc` and M14). `--model-url` needs `--boundary srt`
//! and a macOS account chat runs only under `none` (design 0.10, R16), so
//! there was no route.
//!
//! In a build with `macos-accounts-test` only, `derm run` reads
//! `DERM_CI_MODEL_URL` from its own environment for a macOS account chat. A
//! loopback URL (`http://127.0.0.1:<port>`, `http://localhost:<port>` or
//! `http://[::1]:<port>`) goes into the plan as `ANTHROPIC_BASE_URL` in
//! place of the tap, whose port the chat's profile then admits
//! (`wire::loopback_ports`), and the chat says it runs untapped, as
//! `--no-tap` does (case 127). Any other value refuses the chat, naming the
//! variable, before anything is made.
//!
//! The guard against a release build: this whole file is compiled out of a
//! build without the feature (the inner `cfg` below), so a default build
//! holds no read of the variable (`lf_tests`: a source check and a check of
//! the test program's own bytes), and `agents/macos/off.rs` refuses to
//! compile the feature without debug assertions; no release profile in the
//! workspace turns them on (`lf_tests`).
#![cfg(feature = "macos-accounts-test")]

use serde_json::{json, Value};

/// The variable the seam reads, in `derm run`'s own environment.
pub(crate) const VAR: &str = "DERM_CI_MODEL_URL";

/// `url` is `http://<loopback host>:<port>` with an optional path: the host
/// `127.0.0.1`, `localhost` or `[::1]`, a port of 1 to 65535, no user part,
/// and no space, NUL or newline.
pub(crate) fn loopback(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b == 0 || b.is_ascii_control())
    {
        return false;
    }
    let (authority, _path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return false;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some(hp) => hp,
        None => return false,
    };
    let port_ok = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p));
    port_ok && matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// The seam for a macOS account chat's plan `env_set`: `None` when `get`
/// gives no [`VAR`] (the chat is tapped as before); `Some(tap record)`
/// after `ANTHROPIC_BASE_URL` is set to its loopback URL (and the tap's
/// route left out); `Err` naming the variable when its value is not a
/// loopback URL. The value is never printed: only that it was refused.
pub(crate) fn apply(
    env_set: &mut Vec<(String, String)>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Value>, String> {
    let Some(url) = get(VAR) else {
        return Ok(None);
    };
    if !loopback(&url) {
        return Err(format!(
            "derm run: {VAR} is refused: the test build's model seam takes a loopback URL only \
             (http://127.0.0.1:<port>, http://localhost:<port> or http://[::1]:<port>, G2b \
             decision 48); not starting the harness"
        ));
    }
    env_set.retain(|(k, _)| k != "ANTHROPIC_BASE_URL" && k != "DERM_TAP_ROUTE");
    env_set.push(("ANTHROPIC_BASE_URL".into(), url.clone()));
    eprintln!(
        "derm run: {VAR} (the test build's model seam, G2b decision 48): this chat runs untapped, \
         its model at {url}; its gate and the OS feed still record it"
    );
    Ok(Some(
        json!({"on": false, "via": "none", "reason": "no-tap-flag"}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_loopback_url_is_taken_and_it_replaces_the_tap() {
        for good in [
            "http://127.0.0.1:41011",
            "http://localhost:9/v1",
            "http://[::1]:65535/",
        ] {
            assert!(loopback(good), "{good}");
        }
        for bad in [
            "http://192.0.2.1:9/v1",
            "https://127.0.0.1:9",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://u:p@127.0.0.1:9",
            "http://127.0.0.1.example:9",
            "http://127.0.0.1:9/a b",
            "",
        ] {
            assert!(!loopback(bad), "{bad}");
        }
        let mut env = vec![
            (
                "ANTHROPIC_BASE_URL".to_string(),
                "http://127.0.0.1:1".to_string(),
            ),
            ("DERM_TAP_ROUTE".to_string(), "x".to_string()),
        ];
        assert_eq!(apply(&mut env, &|_| None), Ok(None));
        assert_eq!(env.len(), 2);
        let r = apply(&mut env, &|_| Some("http://127.0.0.1:41011".into())).unwrap();
        assert_eq!(r.unwrap()["on"], false);
        assert_eq!(
            env,
            [(
                "ANTHROPIC_BASE_URL".to_string(),
                "http://127.0.0.1:41011".to_string()
            )]
        );
        let e = apply(&mut env, &|_| Some("http://192.0.2.1:9/v1".into())).unwrap_err();
        assert!(
            e.contains(VAR) && e.contains("loopback") && !e.contains("192.0.2.1"),
            "{e}"
        );
    }
}
