//! The sign-in to a server, in the person's browser.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use rmcp::transport::auth::{
    AuthorizationManager, AuthorizationMetadata, AuthorizationRequest, AuthorizationSession,
};

use crate::browser::Waiting;
use crate::fault::Fault;
use crate::keep::{renewal, Keep, Store};
use crate::server::{safe, Server};
use crate::{identity, tls};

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
/// new sign-in is there. `document`: [`identity::DOCUMENT`], but in a test.
pub async fn sign_in(
    server: &Server,
    keep: Arc<dyn Keep>,
    document: Option<&str>,
    open: impl FnOnce(&str) -> Result<(), String>,
    limit: Duration,
) -> Result<Signed, Fault> {
    tls();
    let find = "finding the sign-in server";
    let mut manager = AuthorizationManager::new(server.url().clone())
        .await
        .map_err(|e| Fault::auth(find, &e))?;
    let store = Store::new(keep, server.clone());
    manager.set_credential_store(store.clone());
    let found = manager.resolve_metadata().await;
    let found = found.map_err(|e| Fault::auth(find, &e))?;
    if !found.source.is_discovered() {
        return Err(Fault::new(find, "the server says nothing of a sign-in"));
    }
    all_safe(server, &found.metadata).map_err(|e| Fault::new(find, e))?;
    let Some(from) = found.metadata.issuer.clone() else {
        return Err(Fault::new(
            find,
            "the sign-in server does not say who it is",
        ));
    };
    manager.set_metadata(found.metadata);

    let waiting = Waiting::start().await?;
    let mut request = AuthorizationRequest::new(waiting.address())
        .with_client_name(identity::NAME)
        .with_initial_scope_selection();
    if let Some(document) = document {
        request = request.with_client_metadata_url(document);
    }
    let session = AuthorizationSession::new(manager, request)
        .await
        .map_err(|(_, e)| Fault::auth("registering derm with the sign-in server", &e))?;

    let page = session.get_authorization_url().to_string();
    let state = Url::parse(&page).ok().and_then(|u| {
        let state = u.query_pairs().find(|(k, _)| k == "state")?.1.into_owned();
        (!state.is_empty()).then_some(state)
    });
    let state = state.ok_or_else(|| Fault::new(find, "it did not work"))?;
    open(&page).map_err(|e| Fault::new("opening the browser", e))?;
    let answer = waiting.answer(&state, limit).await?;

    let step = "taking the sign-in";
    // A renewal of the old sign-in that is under way ends first.
    let turn = store.turn().await;
    let done = session.handle_callback_url(&answer).await;
    drop(turn);
    done.map_err(|e| Fault::auth(step, &e))?;
    // As it is kept, not as it was given.
    let kept = store.kept().map_err(|e| Fault::new(step, e))?;
    let kept = kept.ok_or_else(|| Fault::new(step, "it was not kept"))?;
    if kept.signed.issuer.as_deref() != Some(&from) {
        return Err(Fault::new(step, "the answer names another sign-in server"));
    }
    Ok(Signed {
        from,
        by_document: Some(kept.signed.client_id.as_str()) == document,
        renews: renewal(&kept.signed).is_some(),
        lasts: lasts(&kept.signed),
    })
}

/// Whether nobody on the way can read what goes to a sign-in server of `server`'s.
pub(crate) fn all_safe(server: &Server, its: &AuthorizationMetadata) -> Result<(), &'static str> {
    let places = [&its.authorization_endpoint, &its.token_endpoint];
    let mut places = places.into_iter().chain(&its.registration_endpoint);
    // On this machine's own address only for a server that is there itself.
    let own = server.url().scheme() == "http";
    let good = |u: &Url| safe(u) && (own || u.scheme() == "https");
    match places.all(|place| Url::parse(place).is_ok_and(|u| good(&u))) {
        true => Ok(()),
        false => Err("the sign-in server's address is not https"),
    }
}

fn lasts(signed: &rmcp::transport::auth::StoredCredentials) -> Option<Duration> {
    let v = serde_json::to_value(signed.token_response.as_ref()?).ok()?;
    v.get("expires_in")?.as_u64().map(Duration::from_secs)
}
