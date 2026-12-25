//! Who derm is to a sign-in server.

/// The address of derm's public client document, the one place it is set. A server that
/// takes such documents knows derm by this address, letter for letter, so another address
/// is another client and everybody signs in again.
///
/// `None`: there is no document yet, and derm registers itself with each server.
pub const DOCUMENT: Option<&str> = None;

/// The name a person reads on the page where they allow the sign-in.
pub const NAME: &str = "derm";
