//! What went wrong, in words that can be shown and written down.

use std::fmt;

use rmcp::transport::auth::AuthError;

/// A step that failed, and why. It never holds what a server wrote, but for the short
/// codes that OAuth names, and the address of a sign-in server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    /// What derm was doing.
    pub step: &'static str,
    pub why: String,
    /// Only a new sign-in helps.
    pub sign_in_again: bool,
    /// The server was not reached or did not answer in time.
    pub unreached: bool,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.step, self.why)
    }
}

impl std::error::Error for Fault {}

/// The codes of RFC 6749, 7591, 8707 and 9207.
const CODES: &[&str] = &[
    "access_denied",
    "invalid_client_metadata",
    "invalid_client",
    "invalid_grant",
    "invalid_redirect_uri",
    "invalid_request",
    "invalid_scope",
    "invalid_target",
    "server_error",
    "temporarily_unavailable",
    "unauthorized_client",
    "unsupported_grant_type",
    "unsupported_response_type",
];

/// The code in `text`, as one of [`CODES`].
pub(crate) fn code(text: &str) -> Option<&'static str> {
    CODES.iter().copied().find(|c| text.contains(c))
}

impl Fault {
    pub(crate) fn new(step: &'static str, why: impl Into<String>) -> Fault {
        Fault {
            step,
            why: why.into(),
            sign_in_again: false,
            unreached: false,
        }
    }

    pub(crate) fn again(step: &'static str, why: impl Into<String>) -> Fault {
        Fault {
            sign_in_again: true,
            ..Fault::new(step, why)
        }
    }

    /// No answer, which another try may bring.
    pub(crate) fn unreached(step: &'static str, why: impl Into<String>) -> Fault {
        Fault {
            unreached: true,
            ..Fault::new(step, why)
        }
    }

    /// The SDK's error in our words: its own text may hold a server's answer.
    pub(crate) fn auth(step: &'static str, e: &AuthError) -> Fault {
        let with = |what: &str, text: &str| match code(text) {
            Some(c) => format!("{what} ({c})"),
            None => what.to_string(),
        };
        match e {
            AuthError::AuthorizationRequired | AuthError::TokenExpired => {
                Fault::again(step, "a new sign-in is needed")
            }
            AuthError::TokenRefreshRejected(t) => {
                Fault::again(step, with("the sign-in server refused to renew", t))
            }
            AuthError::TokenRefreshFailed(t) => {
                Fault::new(step, with("the sign-in could not be renewed", t))
            }
            AuthError::TokenExchangeFailed(t) => {
                Fault::new(step, with("the sign-in server gave no sign-in", t))
            }
            AuthError::RegistrationFailed(t) => {
                Fault::new(step, with("the sign-in server did not register derm", t))
            }
            AuthError::AuthorizationFailed(t) | AuthError::OAuthError(t) => {
                Fault::new(step, with("the answer to the sign-in was refused", t))
            }
            // Written by our own store.
            AuthError::CredentialStoreError(t) => Fault::new(step, t.clone()),
            AuthError::AuthorizationServerMismatch { .. } => {
                Fault::new(step, "the answer names another sign-in server")
            }
            AuthError::AuthorizationServerMissingIssuer { .. } => {
                Fault::new(step, "the answer does not name its sign-in server")
            }
            AuthError::NoAuthorizationSupport => {
                Fault::new(step, "the server offers no sign-in that derm knows")
            }
            AuthError::PkceUnsupported => Fault::new(
                step,
                "the sign-in server lacks a protection derm needs (PKCE)",
            ),
            AuthError::HttpError(e) => net(step, e),
            AuthError::MetadataError(_)
            | AuthError::DiscoveryRequestFailed { .. }
            | AuthError::ProtectedResourceMetadataInvalid { .. }
            | AuthError::AuthorizationServersUnavailable { .. } => Fault::new(
                step,
                "what the server says of its sign-in could not be used",
            ),
            AuthError::InsufficientScope { .. } | AuthError::InvalidScope(_) => {
                Fault::again(step, "the sign-in does not allow this")
            }
            _ => Fault::new(step, "it did not work"),
        }
    }
}

/// What a failed request says, without its address.
fn net(step: &'static str, e: &reqwest::Error) -> Fault {
    if e.is_timeout() {
        Fault::unreached(step, "the server did not answer in time")
    } else if e.is_connect() {
        Fault::unreached(step, "the server could not be reached")
    } else {
        Fault::new(step, "the server's answer could not be used")
    }
}
