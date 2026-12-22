//! An agent account chat's sign-in route (case 283), on Linux and, since
//! G2b's PA-10, on macOS: the chat's own tunnel (`agents::tunnel`), opened
//! by `derm run` for the chat's life. Moved here from `chat.rs`, which is
//! Linux-only, so the macOS arm (`macos::wire`) opens the same route
//! (`docs/lane_3_g2b_design.md` 3.3). Linux's behaviour is unchanged.

/// Case 283: a renewal inside an agent account's chat. The account reaches
/// loopback only (lane L2's table), so a harness renewing its sign-in in a
/// chat had no way to its sign-in host. A chat with no other proxy gets its
/// own sign-in tunnel (`agents::tunnel`, the login's), which admits only the
/// harness's sign-in hosts on 443 (`run/harness.rs` `sign_in_hosts`:
/// `platform.claude.com` for Claude Code, `auth.openai.com` for Codex),
/// passes TLS through unread, and takes only this chat's own proxy
/// credential, minted per chat and handed over in the environment only. A
/// brokered chat already has derm-egress as its proxy, which passes the same
/// hosts through unread (`broker::account_egress`), so it gets none.
pub(crate) struct SignInRoute {
    pub tunnel: crate::agents::tunnel::Tunnel,
    /// The proxy variables, the URL with its credential: a secret.
    pub env: Vec<(String, String)>,
    pub hosts: Vec<String>,
}

pub(crate) fn sign_in_route(
    harness: &str,
    env_set: &[(String, String)],
    person_env: &dyn Fn(&str) -> Option<String>,
    record: Option<crate::agents::tunnel::Recorder>,
    renewal: Option<crate::agents::tunnel::RenewalGate>,
) -> Result<Option<SignInRoute>, String> {
    // BT-13 (Tony's call 34): an account chat's route admits Codex's
    // ChatGPT backend too.
    let hosts = crate::run::harness::account_sign_in_hosts(harness);
    let proxied = env_set
        .iter()
        .any(|(k, v)| matches!(k.as_str(), "HTTPS_PROXY" | "https_proxy") && !v.is_empty());
    if hosts.is_empty() || proxied {
        return Ok(None);
    }
    let names: Vec<&str> = hosts
        .iter()
        .filter_map(|h| h.strip_suffix(":443"))
        .collect();
    // The person's own http:// proxy, as the login's tunnel follows it.
    let upstream = crate::agents::tunnel::upstream_from(person_env).unwrap_or(None);
    let tunnel = crate::agents::tunnel::Tunnel::start_with(&names, upstream, record, renewal)
        .map_err(|e| format!("the chat's sign-in tunnel did not open: {e}"))?;
    let url = tunnel.url();
    let loopback = "localhost,127.0.0.1,::1".to_string();
    Ok(Some(SignInRoute {
        tunnel,
        env: vec![
            ("HTTPS_PROXY".into(), url.clone()),
            ("https_proxy".into(), url),
            ("NO_PROXY".into(), loopback.clone()),
            ("no_proxy".into(), loopback),
        ],
        hosts: names.iter().map(|h| format!("{h}:443")).collect(),
    }))
}

/// The chat's sign-in tunnel, kept for the life of `derm run` (its threads
/// serve until the process ends).
static SIGN_IN_ROUTE: std::sync::Mutex<Option<crate::agents::tunnel::Tunnel>> =
    std::sync::Mutex::new(None);

/// At the chat's end, what its sign-in tunnel refused or could not reach,
/// once each, and how many connections it turned away for want of room
/// (review R7: the records hold each connection; this is the line a person
/// at the terminal sees).
pub(crate) fn finish_sign_in_route() {
    let Ok(mut slot) = SIGN_IN_ROUTE.lock() else {
        return;
    };
    let Some(t) = slot.take() else {
        return;
    };
    for line in sign_in_route_lines(&t.refused(), &t.failed(), t.over_cap()) {
        eprintln!("{line}");
    }
}

pub(crate) fn sign_in_route_lines(
    refused: &[String],
    failed: &[String],
    over_cap: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    if !refused.is_empty() {
        out.push(format!(
            "derm run: the chat's sign-in tunnel refused: {}",
            refused.join("; ")
        ));
    }
    if !failed.is_empty() {
        out.push(format!(
            "derm run: the chat's sign-in tunnel could not reach: {}",
            failed.join("; ")
        ));
    }
    if over_cap > 0 {
        out.push(format!(
            "derm run: the chat's sign-in tunnel turned away {over_cap} connection(s) over its cap of {}",
            crate::agents::tunnel::MAX_CONNECTIONS
        ));
    }
    out
}

/// The start lines that say the route (case 283): the tunnel's address with
/// its credential masked, the hosts it admits, and, for a harness whose
/// route passes a backend unread (BT-13), that line too.
pub(crate) fn route_lines(harness: &str, r: &SignInRoute) -> Vec<String> {
    let mut out = vec![format!(
        "derm run: {harness} renews its own sign-in through this chat's tunnel at {}, which admits only {} on 443, unread, and takes only this chat's proxy credential",
        r.tunnel.shown_url(),
        r.hosts
            .iter()
            .map(|h| h.trim_end_matches(":443"))
            .collect::<Vec<_>>()
            .join(", ")
    )];
    if let Some(line) =
        crate::run::harness::unread_backend_line(harness, "this chat's tunnel", "signin.connect")
    {
        out.push(line);
    }
    out
}

/// Keeps the chat's tunnel for the life of `derm run`, for
/// [`finish_sign_in_route`].
pub(crate) fn keep(tunnel: Option<crate::agents::tunnel::Tunnel>) {
    if let Ok(mut slot) = SIGN_IN_ROUTE.lock() {
        *slot = tunnel;
    }
}
