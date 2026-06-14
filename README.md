# wyrtloom-users

An argon2id-backed user directory plugin for the [Wyrtloom](https://github.com/codepilots/wyrtloom)
dashboard ecosystem.

`UserStore` implements [`wyrtloom_core::users::UserDirectory`] over an injected
`Arc<dyn wyrtloom_core::persistence::PersistenceProvider>`. It is **storage-agnostic**:
it speaks only the document/collection contract and never touches SQLite (or any
concrete database) directly, so the backing store is fully swappable.

## Design

- Users live in a single `"users"` collection, indexed on `"username"`, with the
  record id equal to the username. Each document is:

  ```json
  {
    "username": "...",
    "password_hash": "$argon2id$...",
    "roles": ["Operator"],
    "active": true,
    "created_at": "...",
    "failed_attempts": 0,
    "locked_until": null
  }
  ```

- `create(NewUser)` rejects duplicates (indexed `username` query), hashes the
  password with argon2id (per-user random salt), and stores the user.
- `authenticate(username, password)` verifies in constant time and applies the
  security properties below.
- `get(id)` / `list()` read users back as `wyrtloom_core::users::User` values.

## Usage

```rust
use std::sync::Arc;
use wyrtloom_users::UserStore;
use wyrtloom_core::users::{NewUser, Role, UserDirectory};

let backing = Arc::new(some_persistence_provider);   // e.g. SqliteStore
let users = UserStore::new(backing)?;

// First-run bootstrap. The operator MUST supply the password — there is no default.
users.ensure_admin("admin", &operator_supplied_password)?;

let user = users.authenticate("admin", &operator_supplied_password)?;
assert!(user.has_role(Role::Admin));
# Ok::<(), wyrtloom_core::users::AuthError>(())
```

### First-run bootstrap

`ensure_admin(username, password)` is idempotent and ships **no default or seeded
password**. The operator must supply the admin password on first run (e.g. from an
environment variable or secrets manager). If the account already exists the call is a
no-op and the existing password is left untouched, so it is safe to call on every boot
and will not clobber a rotated password.

## Security

- **argon2id** with a per-user CSPRNG salt; passwords are stored only as PHC strings,
  never as plaintext.
- **Uniform timing**: the unknown-user path runs an argon2 verify against a fixed dummy
  hash, so authentication takes comparable time whether or not the account exists — no
  user-enumeration oracle.
- **Constant-time verification** via argon2's own comparison.
- **Per-account lockout/backoff**: after 5 consecutive failures an account is locked for
  300 seconds; the counters are tracked in the user document. While locked, even the
  correct password is rejected.

Authorization (per-request role checks, session lifetime, revocation) is the caller's
responsibility — this crate verifies identity only.

## Development

Run the test suite (uses a real in-memory `wyrtloom_store_sqlite::SqliteStore`):

```sh
cargo build && cargo test && cargo clippy --all-targets
```

## License

Apache-2.0. See [LICENSE](LICENSE).
