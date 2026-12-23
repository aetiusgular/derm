//! What `derm agents login` and `status` know of each harness's own sign-in,
//! read at the version in use (plans/parallel/acct_L4.md, Research):
//!
//! - **Claude Code 2.1.322.** `claude auth login` is its own sign-in
//!   (`claude auth --help`: "login  Sign in to your Anthropic account";
//!   `--claudeai`, a Claude subscription, is the default). With no browser it
//!   prints the authorize URL and waits for the pasted code (run in the
//!   cloud). It then posts the code to `https://platform.claude.com/v1/oauth/token`
//!   (its bundle; a CONNECT to `platform.claude.com:443` seen through a proxy,
//!   run) and asks `https://api.anthropic.com/api/oauth/claude_cli/roles` (its
//!   bundle, not run). On Linux it keeps the sign-in in
//!   `<config dir>/.credentials.json`, the config dir being
//!   `CLAUDE_SECURESTORAGE_CONFIG_DIR`, else `CLAUDE_CONFIG_DIR`, else
//!   `~/.claude` (its bundle: `storagePath:Oe(e,".credentials.json")`; rules
//!   case 186: on Linux the file is its store). `~/.claude.json` and
//!   `~/.claude/` appear before any sign-in (`claude auth status` makes
//!   them), so only `.credentials.json` says signed in.
//! - **Codex 0.167.2.** `codex login --device-auth` asks
//!   `https://auth.openai.com/api/accounts/deviceauth/usercode`, polls
//!   `.../deviceauth/token` and exchanges the code at the same issuer
//!   (`codex-rs/login/src/device_code_auth.rs:165-227`, `server.rs:78`
//!   `DEFAULT_ISSUER`; a CONNECT to `auth.openai.com:443` seen, run), then
//!   writes `$CODEX_HOME/auth.json` (default `~/.codex`) in its default file
//!   store (rules cases 186, 190). `codex login status` makes `auth.lock` and
//!   `auth.json.lock` with no sign-in (run), so only `auth.json` counts.
//!
//! Pi is not here: its `/login` signs in to several providers, Claude
//! subscriptions among them, which Anthropic's terms keep for its own apps
//! (note CB 4.1); Tony's call.

/// One harness's sign-in.
pub struct SignIn {
    /// derm's id for the harness (`run/harness.rs`).
    pub id: &'static str,
    /// The program and its sign-in words, run as the account.
    pub argv: &'static [&'static str],
    /// The file the sign-in leaves, from the account's home, for a harness
    /// whose sign-in is not in the account's store (`signin.rs`; Codex's and,
    /// with its switch on, Claude Code's are, at `signin/<id>/`). Its
    /// presence is all derm ever learns of it.
    pub file: &'static str,
    /// What the sign-in itself dials, on 443: all the login's tunnel admits.
    pub hosts: &'static [&'static str],
    /// The vendor, for what derm says.
    pub vendor: &'static str,
    /// Step S6: the harness's own status command's words, run as the
    /// account; derm reads only whether it says signed in, and how.
    pub status: &'static [&'static str],
    /// Step S7: the harness's own logout's words, run as the account
    /// through a tunnel to `hosts`, so its revoke can reach the vendor.
    pub logout: &'static [&'static str],
    /// Step S7: what the logout asks of the vendor, from note CF section 5.
    /// Neither logout here reports a revoke that failed, so derm says only
    /// that the logout reached the vendor.
    pub revoke: &'static str,
    /// Where the vendor lists the person's sign-ins, the one place that shows
    /// whether a revoke took.
    pub sessions: &'static str,
}

pub const ALL: &[SignIn] = &[
    SignIn {
        id: "claude-code",
        argv: &["claude", "auth", "login"],
        file: ".claude/.credentials.json",
        hosts: &["platform.claude.com", "api.anthropic.com"],
        vendor: "Anthropic",
        // Claude Code 2.1.322 `authStatus` (`si`, binary offset 315,394,447):
        // JSON with `loggedIn` and `authMethod`, exit 0 when signed in, 1
        // when not; it reads the store and posts no refresh (V by read).
        status: &["auth", "status"],
        logout: &["auth", "logout"],
        // Note CF section 5 (V by read, 2.1.322): `POST
        // platform.claude.com/v1/oauth/token/revoke` with the refresh token,
        // 5 s, best effort: a failed one is only logged ("OAuth token revoke
        // failed ... continuing with local logout"), then the store is
        // deleted and the logout exits 0. Box test 2's S-B3 (1 Dec,
        // `acctP_box_test2_steps.md`): after one logout Anthropic refused the
        // old refresh token (V); that the revoke, not a rotation, is why is I.
        revoke: "Claude Code's logout asks Anthropic to revoke the sign-in (POST platform.claude.com/v1/oauth/token/revoke), then deletes it, and does not report a failed revoke",
        // Read 23 Dec 2026, https://support.claude.com/en/articles/10310342:
        // "your sign-ins and tokens are listed in Settings > Account, under
        // Where you're logged in", each with its own "Log out"; "If they
        // aren't listed there, go to Settings > Claude Code".
        sessions: "claude.ai's settings (https://claude.ai/settings/account, \"Where you're logged in\"; if it is not listed there, Settings > Claude Code)",
    },
    SignIn {
        id: "codex",
        argv: &["codex", "login", "--device-auth"],
        file: ".codex/auth.json",
        hosts: &["auth.openai.com"],
        vendor: "OpenAI",
        // Codex 0.167.2 `run_login_status` (`cli/src/login.rs:488-553`):
        // loads the stored auth (no refresh) and prints one line on stderr,
        // "Logged in using ChatGPT", "Not logged in" or "API key configured
        // - <masked key>"; exit 0 when signed in (V by read).
        status: &["login", "status"],
        logout: &["logout"],
        // Note CF section 5 (V by read): `POST auth.openai.com/oauth/revoke`
        // (`login/src/auth/revoke.rs:55-131`), 10 s, best effort, as JSON
        // where OpenAI's guide says form-encoded, then `auth.json` deleted.
        // Box test 2's S-B3 saw the revoke go out and the file go; S box
        // test's step 9 then put the kept store back and ran `codex exec`
        // through a pass-through stand-in: "your refresh token was
        // revoked" (V by run). That the revoke, not a rotation, is why: I
        // (the token was unused between the copy and the logout).
        // Review P2R-6 (V by read): a failed revoke is only logged
        // (`manager.rs:1079-1081`); the file goes and the logout exits 0
        // (`cli/src/login.rs:609-620`), so derm cannot see this one's
        // answer.
        revoke: "Codex's logout asks OpenAI to revoke the sign-in (POST auth.openai.com/oauth/revoke), then deletes auth.json, and does not report a failed revoke",
        // OpenAI's staff, 7 Sept 2026: its sessions page leaves the Codex CLI
        // out (https://community.openai.com/t/add-oauth-session-management-for-openai-developer-tools-and-codex-cli-oauth-sessions/1385920;
        // `auto_C40.md`, from a stored copy). No other page is known. The
        // page's name is from https://help.openai.com/en/articles/8304786,
        // the same way.
        sessions: "ChatGPT's own settings (Security and login, Active sessions; OpenAI's list may not show a Codex sign-in)",
    },
];

pub fn find(id: &str) -> Option<&'static SignIn> {
    ALL.iter().find(|s| s.id == id)
}

/// What `status` says beside a Claude Code sign-in (note CB 4.1, read whole
/// at https://code.claude.com/docs/en/legal-and-compliance).
pub const INDIVIDUAL_USE: &str = "Anthropic's terms: \"Advertised usage limits for Pro and Max plans assume ordinary, individual usage of Claude Code and the Agent SDK\"; many chats on one subscription may not be that (https://code.claude.com/docs/en/legal-and-compliance)";
