//! Where a sign-in is kept.

use rmcp::transport::auth::{
    AuthError, CredentialRefreshGuard, CredentialStore, StoredCredentials, VendorExtraTokenFields,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;

use crate::server::Server;

/// A place for sign-ins, each under its tool's name. An error never holds what is kept.
pub trait Keep: Send + Sync {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, String>;
    /// Puts `what` in the place of what is there, whole or not at all.
    fn save(&self, name: &str, what: &[u8]) -> Result<(), String>;
    /// Whether there was one.
    fn remove(&self, name: &str) -> Result<bool, String>;
}

/// The macOS login keychain. An item made here belongs to the program that made it: by its
/// signature the system lets that program and its later versions read it, and asks the
/// person before any other. This program shows no such question itself; it gets an error.
///
/// Every write makes the item anew. Whoever makes an item says who may read it, and any
/// program of the person's can make one of this name, so none is ever written into.
#[cfg(target_os = "macos")]
pub struct Keychain {
    service: &'static str,
}

#[cfg(target_os = "macos")]
impl Keychain {
    /// `service`: what all of its items are called in the keychain.
    pub fn new(service: &'static str) -> Keychain {
        Keychain { service }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{Keep, Keychain};
    use core_foundation::data::CFData;
    use security_framework::base::Error;
    use security_framework::item::{ItemAddOptions, ItemAddValue, ItemClass};
    use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
    use security_framework::passwords::{delete_generic_password, get_generic_password};

    /// `errSecItemNotFound`.
    const NOT_THERE: i32 = -25300;

    /// The first is let go first.
    struct Quiet(
        #[allow(dead_code)] KeychainUserInteractionLock,
        #[allow(dead_code)] std::sync::MutexGuard<'static, ()>,
    );

    /// No question of the system's while this lives. It counts for the whole process, so
    /// one at a time.
    fn quiet() -> Result<Quiet, String> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let lock = SecKeychain::disable_user_interaction().map_err(|e| said(&e))?;
        Ok(Quiet(lock, one))
    }

    fn said(e: &Error) -> String {
        match e.code() {
            // errSecInteractionNotAllowed, errSecInteractionRequired, errSecAuthFailed.
            -25308 | -25315 | -25293 => format!(
                "the keychain is locked, or the item belongs to another program ({})",
                e.code()
            ),
            code => format!("the keychain gave an error ({code})"),
        }
    }

    impl Keep for Keychain {
        fn load(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
            let _quiet = quiet()?;
            match get_generic_password(self.service, name) {
                Ok(what) => Ok(Some(what)),
                Err(e) if e.code() == NOT_THERE => Ok(None),
                Err(e) => Err(said(&e)),
            }
        }

        fn save(&self, name: &str, what: &[u8]) -> Result<(), String> {
            let _quiet = quiet()?;
            let add = || {
                let (class, data) = (ItemClass::generic_password(), CFData::from_buffer(what));
                let mut new = ItemAddOptions::new(ItemAddValue::Data { class, data });
                // An error, and no write, where another one is there again by now.
                let new = new.set_service(self.service).set_account_name(name);
                new.add().map_err(|e| said(&e))
            };
            super::anew(|| self.delete(name), add)
        }

        fn remove(&self, name: &str) -> Result<bool, String> {
            let _quiet = quiet()?;
            self.delete(name)
        }
    }

    impl Keychain {
        fn delete(&self, name: &str) -> Result<bool, String> {
            match delete_generic_password(self.service, name) {
                Ok(()) => Ok(true),
                Err(e) if e.code() == NOT_THERE => Ok(false),
                Err(e) => Err(said(&e)),
            }
        }
    }
}

/// Puts an item in the place of what is there under its name: `delete`, then `add`.
#[cfg(any(target_os = "macos", test))]
fn anew(
    delete: impl FnOnce() -> Result<bool, String>,
    add: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    delete()?;
    add()
}

/// A folder of the person's own, with one file for each sign-in that only they can read.
#[cfg(unix)]
pub struct Folder {
    dir: std::path::PathBuf,
}

#[cfg(unix)]
impl Folder {
    /// `dir` is made if it is not there. One that others can read or that is not the
    /// person's own is refused.
    pub fn new(dir: impl Into<std::path::PathBuf>) -> Result<Folder, String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let dir = dir.into();
        let made = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir);
        made.map_err(|e| format!("the folder for sign-ins cannot be made: {}", e.kind()))?;
        let there = std::fs::symlink_metadata(&dir).map_err(|e| e.kind().to_string())?;
        // SAFETY: it takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        if !there.is_dir() || there.uid() != me || there.mode() & 0o077 != 0 {
            return Err("the folder for sign-ins is open to others".into());
        }
        Ok(Folder { dir })
    }

    fn at(&self, name: &str) -> std::path::PathBuf {
        self.dir.join(format!("{name}.signin"))
    }
}

#[cfg(unix)]
impl Keep for Folder {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut open = std::fs::OpenOptions::new();
        let open = open.read(true).custom_flags(libc::O_NOFOLLOW);
        let mut file = match open.open(self.at(name)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("the sign-in cannot be read: {}", e.kind())),
        };
        let there = file.metadata().map_err(|e| e.kind().to_string())?;
        if there.mode() & 0o077 != 0 {
            return Err("the sign-in's file is open to others".into());
        }
        let mut what = Vec::new();
        let read = file.read_to_end(&mut what);
        read.map_err(|e| format!("the sign-in cannot be read: {}", e.kind()))?;
        Ok(Some(what))
    }

    fn save(&self, name: &str, what: &[u8]) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let said = |e: std::io::Error| format!("the sign-in cannot be written: {}", e.kind());
        let new = self.dir.join(format!("{name}.new"));
        // Left by a write that was cut off.
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(said(e)),
            _ => {}
        }
        let mut open = std::fs::OpenOptions::new();
        let mut file = open
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)
            .map_err(said)?;
        file.write_all(what).map_err(said)?;
        file.sync_all().map_err(said)?;
        std::fs::rename(&new, self.at(name)).map_err(said)?;
        // So that the new name is there after a loss of power as well.
        std::fs::File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(said)
    }

    fn remove(&self, name: &str) -> Result<bool, String> {
        match std::fs::remove_file(self.at(name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("the sign-in cannot be deleted: {}", e.kind())),
        }
    }
}

/// A sign-in as it is kept.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kept {
    v: u32,
    /// The server that it is for. It is sent to no other, whatever a file says that an
    /// agent could change.
    url: String,
    /// The sign-in, with the server that gave it.
    pub(crate) signed: StoredCredentials,
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kept")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// One server's sign-in, for the SDK.
#[derive(Clone)]
pub(crate) struct Store {
    keep: Arc<dyn Keep>,
    server: Server,
    /// Whoever changes what is kept for this tool, one at a time ([`turn`]).
    renewing: Arc<tokio::sync::Mutex<()>>,
}

/// The turn to change what `keep` has for `name`: a renewal, a new sign-in and a removal
/// each take it, so that a renewal under way puts nothing back over the other two.
fn turn(keep: &Arc<dyn Keep>, name: &str) -> Arc<tokio::sync::Mutex<()>> {
    type Turns = std::collections::HashMap<(usize, String), Arc<tokio::sync::Mutex<()>>>;
    static ALL: std::sync::Mutex<Option<Turns>> = std::sync::Mutex::new(None);
    let place = Arc::as_ptr(keep).cast::<()>() as usize;
    let mut all = ALL.lock().unwrap_or_else(|e| e.into_inner());
    let all = all.get_or_insert_with(Turns::new);
    let _ = all.entry((place, name.to_string()));
    Arc::default()
}

/// Deletes the sign-in to `server`, once no renewal is under way. Whether there was one.
pub async fn sign_out(server: &Server, keep: &Arc<dyn Keep>) -> Result<bool, String> {
    let _turn = turn(keep, server.name()).lock_owned().await;
    keep.remove(server.name())
}

/// Whether there is a sign-in to `server`, and whether it is of use: a server that refused
/// to renew one leaves it at its end.
pub fn there_is(server: &Server, keep: &Arc<dyn Keep>) -> Result<Option<bool>, String> {
    let kept = Store::new(keep.clone(), server.clone()).kept()?;
    Ok(kept.map(|k| k.signed.token_response.is_some()))
}

impl Store {
    /// Waits for the turn to change what is kept.
    pub(crate) async fn turn(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.renewing.clone().lock_owned().await
    }

    pub(crate) fn new(keep: Arc<dyn Keep>, server: Server) -> Store {
        Store {
            renewing: turn(&keep, server.name()),
            keep,
            server,
        }
    }

    /// The sign-in, if there is one and it is this server's.
    pub(crate) fn kept(&self) -> Result<Option<Kept>, String> {
        let Some(what) = self.keep.load(self.server.name())? else {
            return Ok(None);
        };
        // serde's own error quotes what it read.
        let kept: Kept = serde_json::from_slice(&what)
            .map_err(|_| "the sign-in that is kept cannot be read".to_string())?;
        if kept.v != 1 {
            return Err("the sign-in that is kept is of another version of derm".into());
        }
        if kept.url != self.server.url().as_str() {
            return Err("the sign-in that is kept is for another address".into());
        }
        Ok(Some(kept))
    }

    fn put(&self, mut signed: StoredCredentials) -> Result<(), String> {
        if let Some(t) = signed.token_response.as_mut() {
            // Who the person is, and what else a server adds: derm needs none of it.
            t.set_extra_fields(VendorExtraTokenFields::default());
        }
        let url = self.server.url().to_string();
        let kept = Kept { v: 1, url, signed };
        let what = serde_json::to_vec(&kept).map_err(|_| "it cannot be written".to_string())?;
        self.keep.save(self.server.name(), &what)
    }
}

#[async_trait::async_trait]
impl CredentialStore for Store {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        let kept = self.kept().map_err(AuthError::CredentialStoreError)?;
        Ok(kept.map(|k| k.signed))
    }

    async fn save(&self, signed: StoredCredentials) -> Result<(), AuthError> {
        let mut said = String::new();
        // After a renewal the old one is used up: what is not kept now is lost.
        for wait in [0, 100, 400] {
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            match self.put(signed.clone()) {
                Ok(()) => return Ok(()),
                Err(e) => said = e,
            }
        }
        Err(AuthError::CredentialStoreError(said))
    }

    /// The SDK's wish when another sign-in server is named. A sign-in goes only when the
    /// person says so.
    async fn clear(&self) -> Result<(), AuthError> {
        Err(AuthError::CredentialStoreError(
            "the server names another sign-in server than the one that gave the sign-in".into(),
        ))
    }

    /// It is of no more use, and to send it again would look like a theft.
    async fn on_refresh_token_rejected(&self, old: &StoredCredentials) -> Result<(), AuthError> {
        let now = self.kept().map_err(AuthError::CredentialStoreError)?;
        let received = |s: &StoredCredentials| s.token_received_at;
        if let Some(Kept { mut signed, .. }) = now {
            if received(&signed) == received(old) && renewal(&signed) == renewal(old) {
                signed.token_response = None;
                self.put(signed).map_err(AuthError::CredentialStoreError)?;
            }
        }
        Ok(())
    }

    async fn acquire_refresh_guard(&self) -> Result<Option<CredentialRefreshGuard>, AuthError> {
        let guard = self.turn().await;
        Ok(Some(CredentialRefreshGuard::new(guard)))
    }
}

/// What a sign-in is renewed with.
pub(crate) fn renewal(signed: &StoredCredentials) -> Option<String> {
    let t = signed.token_response.as_ref()?;
    // The SDK gives it no public reader of its own; its written form does.
    let v = serde_json::to_value(t).ok()?;
    v.get("refresh_token")?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::anew;
    use std::cell::RefCell;

    /// An item as a keychain has it: who may read it was said by whoever made it, and
    /// stays so when another program writes into it.
    struct Item {
        readers: &'static str,
        what: &'static str,
    }

    fn write(there: Option<Item>, may_delete: bool) -> (Result<(), String>, Option<Item>) {
        let place = RefCell::new(there);
        let delete = || match may_delete {
            true => Ok(place.borrow_mut().take().is_some()),
            false => Err("no".to_string()),
        };
        let add = || {
            let mut place = place.borrow_mut();
            let new = || Item {
                readers: "derm",
                what: "",
            };
            place.get_or_insert_with(new).what = "a sign-in";
            Ok(())
        };
        let done = anew(delete, add);
        (done, place.into_inner())
    }

    #[test]
    fn a_sign_in_is_never_written_into_an_item_that_another_program_made() {
        let others = || {
            Some(Item {
                readers: "everyone",
                what: "",
            })
        };
        for there in [None, others()] {
            let (done, item) = write(there, true);
            let item = item.unwrap();
            assert_eq!((item.readers, item.what), ("derm", "a sign-in"));
            assert!(done.is_ok());
        }
        // One that cannot be deleted gets nothing.
        let (done, item) = write(others(), false);
        assert!(done.is_err() && item.unwrap().what.is_empty());
    }
}
