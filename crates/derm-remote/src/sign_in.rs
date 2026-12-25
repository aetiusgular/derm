//! The sign-in to a server, in the person's browser.

use std::sync::Arc;
use std::time::Duration;

use crate::fault::Fault;
use crate::keep::Keep;
use crate::server::Server;

/// What is known of a sign-in without showing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The server that gave it.
    pub from: String,
    /// derm is known there by its document, not by a registration.
    pub by_document: bool,
    /// It can be renewed with no person there.
    pub renews: bool,
    /// How long it lasts before it is renewed, where the server says it.
    pub lasts: Option<Duration>,
}

/// Signs in to `server`: `open` is given the page where the person allows it, and derm
/// waits up to `limit` for the browser to come back. What is kept already stays until the
/// new sign-in is there. `document`: [`crate::identity::DOCUMENT`], but in a test.
pub async fn sign_in(
    server: &Server,
    keep: Arc<dyn Keep>,
    document: Option<&str>,
    open: impl FnOnce(&str) -> Result<(), String>,
    limit: Duration,
) -> Result<Signed, Fault> {
    let _ = (server, keep, document, open, limit);
    Err(Fault::new("signing in", "it is not built yet"))
}
