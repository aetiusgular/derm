//! G2b L-F, decision 48: the model seam's logic, apart from the name of
//! the variable it reads (`model_seam::VAR`, which only a build with
//! `macos-accounts-test` holds). L-F fix round 6: so that its unit test runs
//! in every `cargo test` (Linux and rust-macos) while only CI's root-macos
//! job builds the test feature (`packaging/macos-accounts-off.test.ts`),
//! this file is compiled into a test build and into a build with the
//! feature, never into a default build that is not a test: the inner `cfg`
//! below. It reads no environment (the caller passes `get`) and holds no
//! copy of the variable's name, so a default test program still holds none
//! (`lf_tests`, decision 48's two guards, unchanged).
#![cfg(any(test, feature = "macos-accounts-test"))]

use serde_json::{json, Value};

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

/// The seam for a macOS account chat's plan `env_set`, reading the variable
/// `var`: `None` when `get` gives no `var` (the chat is tapped as before);
/// `Some(tap record)` after `ANTHROPIC_BASE_URL` is set to its loopback URL
/// (and the tap's route left out); `Err` naming the variable when its value
/// is not a loopback URL. The value is never printed: only that it was
/// refused.
pub(crate) fn apply_named(
    var: &str,
    env_set: &mut Vec<(String, String)>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Value>, String> {
    let Some(url) = get(var) else {
        return Ok(None);
    };
    if !loopback(&url) {
        return Err(format!(
            "derm run: {var} is refused: the test build's model seam takes a loopback URL only \
             (http://127.0.0.1:<port>, http://localhost:<port> or http://[::1]:<port>, G2b \
             decision 48); not starting the harness"
        ));
    }
    env_set.retain(|(k, _)| k != "ANTHROPIC_BASE_URL" && k != "DERM_TAP_ROUTE");
    env_set.push(("ANTHROPIC_BASE_URL".into(), url.clone()));
    eprintln!(
        "derm run: {var} (the test build's model seam, G2b decision 48): this chat runs untapped, \
         its model at {url}; its gate and the OS feed still record it"
    );
    Ok(Some(
        json!({"on": false, "via": "none", "reason": "no-tap-flag"}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in name: the real one must not be in a default test program
    /// (decision 48's guard reads this program's own bytes).
    const VAR: &str = "SEAM_UNDER_TEST";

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
        assert_eq!(apply_named(VAR, &mut env, &|_| None), Ok(None));
        assert_eq!(env.len(), 2);
        // `get` is asked for `var` and nothing else.
        let r = apply_named(VAR, &mut env, &|k| {
            (k == VAR).then(|| "http://127.0.0.1:41011".into())
        })
        .unwrap();
        assert_eq!(r.unwrap()["on"], false);
        assert_eq!(
            env,
            [(
                "ANTHROPIC_BASE_URL".to_string(),
                "http://127.0.0.1:41011".to_string()
            )]
        );
        let e = apply_named(VAR, &mut env, &|_| Some("http://192.0.2.1:9/v1".into())).unwrap_err();
        assert!(
            e.contains(VAR) && e.contains("loopback") && !e.contains("192.0.2.1"),
            "{e}"
        );
    }
}
