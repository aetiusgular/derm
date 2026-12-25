//! Who derm is to a sign-in server.

/// The address of derm's public client document, the one place it is set. A server that
/// takes such documents knows derm by this address, letter for letter, so another address
/// is another client and everybody signs in again.
/// With one that takes none derm registers itself.
///
/// `None` would be: there is no document, and derm registers itself everywhere.
pub const DOCUMENT: Option<&str> = Some("https://aetiusgular.github.io/oauth/derm.json");

/// The name a person reads on the page where they allow the sign-in.
pub const NAME: &str = "derm";
