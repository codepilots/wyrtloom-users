//! Argon2id-backed [`UserDirectory`] plugin for the Wyrtloom dashboard ecosystem.
//!
//! [`UserStore`] implements [`wyrtloom_core::users::UserDirectory`] over an injected
//! [`Arc<dyn PersistenceProvider>`](wyrtloom_core::persistence::PersistenceProvider).
//! It is storage-agnostic: it speaks only the document/collection contract and never
//! touches SQLite (or any concrete database) directly, so the backing store is
//! swappable. Each user is a single JSON document in a `"users"` collection keyed by
//! username and indexed on `"username"`.
//!
//! # Security
//!
//! - Passwords are hashed with **argon2id** using a per-user CSPRNG salt and stored as
//!   a PHC string; plaintext is never persisted.
//! - [`UserStore::authenticate`] runs an argon2 verify against a fixed dummy hash even
//!   when the user is unknown, so authentication takes uniform time regardless of
//!   whether the account exists (no user-enumeration timing oracle).
//! - Verification is constant-time (argon2's own comparison).
//! - Per-account lockout: after [`LOCKOUT_THRESHOLD`] consecutive failures an account is
//!   locked for [`LOCKOUT_WINDOW_SECS`] seconds; the counters live in the user document.
//! - No default/shipped admin password — [`UserStore::ensure_admin`] requires the
//!   operator to supply one (see its docs).

use std::sync::Arc;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use serde_json::json;

use wyrtloom_core::persistence::{
    CollectionSpec, PersistenceProvider, Query, Record, StoreError,
};
use wyrtloom_core::types::Timestamp;
use wyrtloom_core::users::{AuthError, NewUser, Role, User, UserDirectory};

/// Name of the collection holding user documents.
const COLLECTION: &str = "users";

/// Consecutive failed authentications that trigger a lockout.
pub const LOCKOUT_THRESHOLD: u32 = 5;

/// How long (seconds) an account stays locked once the threshold is hit.
pub const LOCKOUT_WINDOW_SECS: i64 = 300;

/// Throwaway password used to mint the per-instance dummy hash. Verifying a real
/// user's password against the dummy hash must always fail; that holds because the
/// dummy carries a fresh random salt minted at construction, independent of any
/// account.
const DUMMY_PLAINTEXT: &[u8] = b"wyrtloom-unknown-user-uniform-timing-placeholder";

/// On-disk shape of a stored user. Kept private; callers see [`User`].
#[derive(Clone, Serialize, Deserialize)]
struct StoredUser {
    username: String,
    /// argon2id PHC string. Never plaintext.
    password_hash: String,
    roles: Vec<Role>,
    active: bool,
    created_at: Timestamp,
    /// Consecutive failed authentication attempts since the last success.
    #[serde(default)]
    failed_attempts: u32,
    /// If set, the account is locked until this instant (UTC).
    #[serde(default)]
    locked_until: Option<Timestamp>,
}

/// Hand-written `Debug` that prints the non-secret fields but never the argon2
/// PHC string. A stray `{:?}` on a [`StoredUser`] must not leak the password hash
/// into logs, so `password_hash` is rendered as `"<redacted>"`.
impl std::fmt::Debug for StoredUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredUser")
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("roles", &self.roles)
            .field("active", &self.active)
            .field("created_at", &self.created_at)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .finish()
    }
}

impl StoredUser {
    fn to_user(&self) -> User {
        User {
            id: self.username.clone(),
            roles: self.roles.clone(),
            active: self.active,
            created_at: self.created_at.clone(),
        }
    }
}

/// Argon2id user directory over an injected persistence provider.
pub struct UserStore {
    store: Arc<dyn PersistenceProvider>,
    argon2: Argon2<'static>,
    /// A PHC string minted at construction with `argon2`'s live parameters, used on
    /// the unknown-user path so the dummy verify always costs exactly what a real
    /// verify costs (no timing drift if the argon2 defaults change).
    dummy_hash: String,
}

impl UserStore {
    /// Build a store over `store`, ensuring the `"users"` collection (indexed on
    /// `"username"`) exists. Uses the argon2 crate's default argon2id parameters,
    /// which track current OWASP guidance.
    pub fn new(store: Arc<dyn PersistenceProvider>) -> Result<Self, AuthError> {
        store
            .ensure_collection(&CollectionSpec {
                name: COLLECTION.to_string(),
                indexed_fields: vec!["username".to_string()],
            })
            .map_err(store_err)?;
        let argon2 = Argon2::default();
        // Mint the dummy hash with the same Argon2 instance so its embedded cost
        // parameters always match those of freshly created user hashes.
        let salt = SaltString::generate(&mut OsRng);
        let dummy_hash = argon2
            .hash_password(DUMMY_PLAINTEXT, &salt)
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Storage(format!("dummy-hash generation failed: {e}")))?;
        Ok(Self {
            store,
            argon2,
            dummy_hash,
        })
    }

    /// Hash a plaintext password to an argon2id PHC string with a fresh CSPRNG salt.
    fn hash_password(&self, password: &str) -> Result<String, AuthError> {
        let salt = SaltString::generate(&mut OsRng);
        self.argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Storage(format!("password hashing failed: {e}")))
    }

    /// Constant-time verify of `password` against a PHC `hash`. Returns `false` on any
    /// mismatch or malformed hash (never errors out the auth path).
    fn verify_password(&self, password: &str, hash: &str) -> bool {
        match PasswordHash::new(hash) {
            Ok(parsed) => self
                .argon2
                .verify_password(password.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    }

    /// Spend a hashing-equivalent verify against the dummy hash. Used on the
    /// unknown-user path so timing does not reveal account existence.
    fn dummy_verify(&self, password: &str) {
        // Result intentionally discarded; this only burns the argon2 cost.
        let _ = self.verify_password(password, &self.dummy_hash);
    }

    /// Look up a stored user by username (record id). `Ok(None)` if absent.
    fn lookup(&self, username: &str) -> Result<Option<StoredUser>, AuthError> {
        match self.store.get(COLLECTION, username) {
            Ok(rec) => decode(rec).map(Some),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(store_err(e)),
        }
    }

    /// Persist a stored user, keyed by username.
    fn save(&self, user: &StoredUser) -> Result<(), AuthError> {
        let doc = serde_json::to_value(user)
            .map_err(|e| AuthError::Storage(format!("user serialization failed: {e}")))?;
        self.store
            .put(
                COLLECTION,
                Record {
                    id: user.username.clone(),
                    doc,
                },
            )
            .map_err(store_err)
    }

    /// Idempotently ensure an admin account exists with the supplied password.
    ///
    /// The operator **must** supply this password on first run; no default or
    /// shipped credential exists. If the account is already present this is a no-op
    /// (the existing password is left untouched), so calling it on every boot is safe
    /// and will not reset a rotated admin password.
    ///
    /// Returns `Ok(true)` if the admin was created by this call, `Ok(false)` if it
    /// already existed.
    pub fn ensure_admin(&self, username: &str, password: &str) -> Result<bool, AuthError> {
        if self.lookup(username)?.is_some() {
            return Ok(false);
        }
        self.create(NewUser {
            username: username.to_string(),
            password: password.to_string(),
            roles: vec![Role::Admin],
        })?;
        Ok(true)
    }

    /// Replace a user's password and lift any lockout. For operators with access to
    /// the store; it does not ask for the old password. Sessions already issued stay
    /// valid until they expire.
    pub fn set_password(&self, username: &str, password: &str) -> Result<(), AuthError> {
        let mut stored = self.lookup(username)?.ok_or(AuthError::NotFound)?;
        stored.password_hash = self.hash_password(password)?;
        stored.failed_attempts = 0;
        stored.locked_until = None;
        self.save(&stored)
    }
}

impl UserDirectory for UserStore {
    fn authenticate(&self, username: &str, password: &str) -> Result<User, AuthError> {
        let Some(mut stored) = self.lookup(username)? else {
            // Unknown user: spend the same argon2 cost, then fail uniformly.
            self.dummy_verify(password);
            return Err(AuthError::InvalidCredential);
        };

        // Disabled accounts are rejected outright. We still spend a verify first so a
        // disabled account is not distinguishable from a wrong-password attempt by
        // timing alone.
        if !stored.active {
            self.dummy_verify(password);
            return Err(AuthError::Disabled);
        }

        // Locked accounts are rejected without revealing whether the password is right.
        if is_locked(&stored) {
            self.dummy_verify(password);
            return Err(AuthError::InvalidCredential);
        }

        if self.verify_password(password, &stored.password_hash) {
            // Success: clear any failure state if needed, then return the user.
            if stored.failed_attempts != 0 || stored.locked_until.is_some() {
                stored.failed_attempts = 0;
                stored.locked_until = None;
                self.save(&stored)?;
            }
            Ok(stored.to_user())
        } else {
            // Failure: increment counter, lock past the threshold, persist.
            stored.failed_attempts = stored.failed_attempts.saturating_add(1);
            if stored.failed_attempts >= LOCKOUT_THRESHOLD {
                stored.locked_until = Some(Timestamp(
                    chrono_now() + chrono::Duration::seconds(LOCKOUT_WINDOW_SECS),
                ));
                // Reset the counter when arming the lock so that, once the window
                // expires, the account starts a fresh full attempt budget. Without
                // this the counter would stay at/above the threshold and the very
                // next post-expiry failure would immediately re-lock, silently
                // degrading the policy from N-strike to one-strike.
                stored.failed_attempts = 0;
            }
            self.save(&stored)?;
            Err(AuthError::InvalidCredential)
        }
    }

    fn create(&self, new: NewUser) -> Result<wyrtloom_core::types::ActorId, AuthError> {
        // Reject duplicates via the indexed `username` query.
        let existing = self
            .store
            .query(
                COLLECTION,
                &Query::ByField {
                    field: "username".to_string(),
                    value: json!(new.username),
                },
            )
            .map_err(store_err)?;
        if !existing.is_empty() {
            return Err(AuthError::AlreadyExists);
        }

        let stored = StoredUser {
            username: new.username.clone(),
            password_hash: self.hash_password(&new.password)?,
            roles: new.roles,
            active: true,
            created_at: Timestamp::now(),
            failed_attempts: 0,
            locked_until: None,
        };
        self.save(&stored)?;
        Ok(new.username)
    }

    fn get(&self, id: &str) -> Result<User, AuthError> {
        match self.lookup(id)? {
            Some(stored) => Ok(stored.to_user()),
            None => Err(AuthError::NotFound),
        }
    }

    fn list(&self) -> Result<Vec<User>, AuthError> {
        let recs = self
            .store
            .query(COLLECTION, &Query::All)
            .map_err(store_err)?;
        recs.into_iter()
            .map(|r| decode(r).map(|s| s.to_user()))
            .collect()
    }
}

/// Current UTC instant, isolated so the lockout logic reads cleanly.
fn chrono_now() -> chrono::DateTime<chrono::Utc> {
    Timestamp::now().0
}

/// Is `stored` currently within its lock window?
fn is_locked(stored: &StoredUser) -> bool {
    match &stored.locked_until {
        Some(until) => until.0 > chrono_now(),
        None => false,
    }
}

/// Decode a persisted record into a [`StoredUser`].
fn decode(rec: Record) -> Result<StoredUser, AuthError> {
    serde_json::from_value(rec.doc)
        .map_err(|e| AuthError::Storage(format!("malformed user document: {e}")))
}

/// Map a storage error into the auth contract's [`AuthError::Storage`].
fn store_err(e: StoreError) -> AuthError {
    AuthError::Storage(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wyrtloom_store_sqlite::SqliteStore;

    fn store() -> UserStore {
        let backing = Arc::new(SqliteStore::in_memory().expect("in-memory store"));
        UserStore::new(backing).expect("user store")
    }

    fn new_user(username: &str, password: &str, roles: Vec<Role>) -> NewUser {
        NewUser {
            username: username.to_string(),
            password: password.to_string(),
            roles,
        }
    }

    #[test]
    fn dummy_hash_is_argon2id_and_matches_live_params() {
        // The dummy hash must be a valid argon2id PHC string (so the unknown-user
        // verify actually spends argon2 cost) AND must carry the same parameters as
        // a freshly created user hash (so the dummy path and the real wrong-password
        // path cost the same — no timing-enumeration oracle).
        let s = store();
        let parsed = PasswordHash::new(&s.dummy_hash).expect("dummy hash must parse");
        assert_eq!(parsed.algorithm.as_str(), "argon2id");

        let real = s.hash_password("a-real-password").unwrap();
        let real_parsed = PasswordHash::new(&real).unwrap();
        assert_eq!(
            parsed.params, real_parsed.params,
            "dummy and real hashes must share cost parameters"
        );
        // And it must never accidentally validate a real password.
        assert!(!s.verify_password("a-real-password", &s.dummy_hash));
    }

    #[test]
    fn set_password_replaces_the_old_one_and_lifts_a_lockout() {
        let s = store();
        s.create(new_user("dana", "first-password", vec![Role::Operator])).unwrap();
        for _ in 0..LOCKOUT_THRESHOLD {
            assert!(s.authenticate("dana", "wrong").is_err());
        }
        assert!(s.authenticate("dana", "first-password").is_err(), "locked");
        s.set_password("dana", "second-password").unwrap();
        assert!(s.authenticate("dana", "first-password").is_err());
        assert_eq!(s.authenticate("dana", "second-password").unwrap().roles, vec![Role::Operator]);
        assert!(matches!(s.set_password("nobody", "x"), Err(AuthError::NotFound)));
        assert!(s.lookup("nobody").unwrap().is_none());
    }

    #[test]
    fn debug_redacts_password_hash() {
        // A stray `{:?}` on a StoredUser must not leak the argon2 PHC string.
        let s = store();
        let hash = s.hash_password("super-secret").unwrap();
        let stored = StoredUser {
            username: "carol".to_string(),
            password_hash: hash.clone(),
            roles: vec![Role::Operator],
            active: true,
            created_at: Timestamp::now(),
            failed_attempts: 0,
            locked_until: None,
        };
        let dbg = format!("{stored:?}");
        assert!(!dbg.contains(&hash), "debug output leaked the password hash");
        assert!(dbg.contains("<redacted>"), "hash field should be redacted");
        // Non-secret fields should still be present.
        assert!(dbg.contains("carol"));
    }

    #[test]
    fn create_and_authenticate_success() {
        let s = store();
        let id = s
            .create(new_user("alice", "correct horse", vec![Role::Operator, Role::Viewer]))
            .expect("create");
        assert_eq!(id, "alice");

        let user = s.authenticate("alice", "correct horse").expect("auth ok");
        assert_eq!(user.id, "alice");
        assert!(user.active);
        assert!(user.has_role(Role::Operator));
        assert!(user.has_role(Role::Viewer));
        assert!(!user.has_role(Role::Admin));
    }

    #[test]
    fn wrong_password_is_invalid() {
        let s = store();
        s.create(new_user("bob", "s3cret", vec![Role::Viewer])).unwrap();
        let err = s.authenticate("bob", "nope").unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredential));
    }

    #[test]
    fn same_password_hashes_differently() {
        let s = store();
        s.create(new_user("u1", "same-password", vec![Role::Viewer])).unwrap();
        s.create(new_user("u2", "same-password", vec![Role::Viewer])).unwrap();

        let r1 = s.store.get(COLLECTION, "u1").unwrap();
        let r2 = s.store.get(COLLECTION, "u2").unwrap();
        let h1 = r1.doc["password_hash"].as_str().unwrap();
        let h2 = r2.doc["password_hash"].as_str().unwrap();
        assert_ne!(h1, h2, "per-user salt must yield distinct PHC strings");
        assert!(h1.starts_with("$argon2id$"), "must be argon2id PHC string");
        assert!(!h1.contains("same-password"), "must never store plaintext");
    }

    #[test]
    fn unknown_user_is_invalid_and_does_not_panic() {
        let s = store();
        // No users created at all. Path must run the dummy verify and fail cleanly.
        let err = s.authenticate("ghost", "whatever").unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredential));
        // Repeatable / consistent.
        let err2 = s.authenticate("ghost", "whatever").unwrap_err();
        assert!(matches!(err2, AuthError::InvalidCredential));
    }

    #[test]
    fn disabled_user_is_rejected() {
        let s = store();
        s.create(new_user("carol", "pw", vec![Role::Viewer])).unwrap();
        // Disable directly through the backing store.
        let mut rec = s.store.get(COLLECTION, "carol").unwrap();
        rec.doc["active"] = json!(false);
        s.store.put(COLLECTION, rec).unwrap();

        let err = s.authenticate("carol", "pw").unwrap_err();
        assert!(matches!(err, AuthError::Disabled));
    }

    #[test]
    fn lockout_after_threshold_blocks_correct_password() {
        let s = store();
        s.create(new_user("dave", "rightpw", vec![Role::Viewer])).unwrap();

        // Exhaust the threshold with wrong passwords.
        for _ in 0..LOCKOUT_THRESHOLD {
            let err = s.authenticate("dave", "wrong").unwrap_err();
            assert!(matches!(err, AuthError::InvalidCredential));
        }

        // Now even the correct password is rejected within the lock window.
        let err = s.authenticate("dave", "rightpw").unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidCredential),
            "locked account must reject even valid credentials"
        );

        // The lock is recorded in the document, and the counter is reset to 0 so
        // that a post-expiry attempt budget starts fresh (no one-strike re-lock).
        let rec = s.store.get(COLLECTION, "dave").unwrap();
        assert!(rec.doc["locked_until"].is_string());
        assert_eq!(rec.doc["failed_attempts"].as_u64().unwrap(), 0);
    }

    #[test]
    fn lock_window_expiry_restores_full_attempt_budget() {
        let s = store();
        s.create(new_user("heidi", "rightpw", vec![Role::Viewer])).unwrap();
        for _ in 0..LOCKOUT_THRESHOLD {
            let _ = s.authenticate("heidi", "wrong");
        }
        // Simulate the lock window having expired by clearing locked_until directly.
        let mut rec = s.store.get(COLLECTION, "heidi").unwrap();
        assert_eq!(rec.doc["failed_attempts"].as_u64().unwrap(), 0);
        rec.doc["locked_until"] = json!(null);
        s.store.put(COLLECTION, rec).unwrap();

        // A single post-expiry failure must NOT immediately re-lock: the correct
        // password right after still authenticates.
        let err = s.authenticate("heidi", "wrong").unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredential));
        let user = s
            .authenticate("heidi", "rightpw")
            .expect("one failure after expiry must not re-lock");
        assert_eq!(user.id, "heidi");
    }

    #[test]
    fn successful_auth_resets_failed_attempts() {
        let s = store();
        s.create(new_user("erin", "pw", vec![Role::Viewer])).unwrap();
        // A few failures, but below the lockout threshold.
        for _ in 0..(LOCKOUT_THRESHOLD - 1) {
            let _ = s.authenticate("erin", "bad");
        }
        s.authenticate("erin", "pw").expect("should still authenticate");
        let rec = s.store.get(COLLECTION, "erin").unwrap();
        assert_eq!(rec.doc["failed_attempts"].as_u64().unwrap(), 0);
        assert!(rec.doc["locked_until"].is_null());
    }

    #[test]
    fn duplicate_create_is_already_exists() {
        let s = store();
        s.create(new_user("frank", "pw", vec![Role::Viewer])).unwrap();
        let err = s
            .create(new_user("frank", "different", vec![Role::Admin]))
            .unwrap_err();
        assert!(matches!(err, AuthError::AlreadyExists));
    }

    #[test]
    fn get_and_list_work() {
        let s = store();
        s.create(new_user("g1", "pw", vec![Role::Viewer])).unwrap();
        s.create(new_user("g2", "pw", vec![Role::Admin])).unwrap();

        let one = s.get("g1").expect("get g1");
        assert_eq!(one.id, "g1");
        assert!(matches!(s.get("missing").unwrap_err(), AuthError::NotFound));

        let mut ids: Vec<String> = s.list().unwrap().into_iter().map(|u| u.id).collect();
        ids.sort();
        assert_eq!(ids, vec!["g1".to_string(), "g2".to_string()]);
    }

    #[test]
    fn ensure_admin_creates_then_is_idempotent() {
        let s = store();
        assert!(s.ensure_admin("root", "operator-supplied").unwrap());
        // Second call is a no-op and must not reset the password.
        assert!(!s.ensure_admin("root", "a-different-password").unwrap());

        let user = s.authenticate("root", "operator-supplied").expect("original pw works");
        assert!(user.has_role(Role::Admin));
        // The would-be replacement password must NOT work.
        assert!(matches!(
            s.authenticate("root", "a-different-password").unwrap_err(),
            AuthError::InvalidCredential
        ));
    }
}
