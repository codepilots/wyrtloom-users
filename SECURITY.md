# Security model — wyrtloom-users

`wyrtloom-users` is an argon2id-backed [`UserDirectory`] (`UserStore`) that performs
credential verification and RBAC role storage over an injected
`Arc<dyn PersistenceProvider>`. This document describes its threat model, the
mechanisms it implements, the rationale behind the non-obvious decisions, and the
sharp edges a caller must handle at the boundary.

All claims below are cited to `src/lib.rs` at the line ranges current as of writing.

---

## Threat model & scope

**What this crate defends.** `UserStore` is the identity-verification layer for the
Wyrtloom dashboard ecosystem. It is responsible for:

- Storing passwords so that a leak of the backing store does not yield plaintext
  credentials.
- Verifying a presented `(username, password)` pair without leaking, through timing,
  whether a given username exists.
- Throttling online password-guessing against a single account via lockout.
- Refusing to ship any usable default credential.

**In scope (attacker capabilities considered):**

- *Offline attacker with a copy of the store* — mitigated by argon2id hashing with
  per-user CSPRNG salts (`src/lib.rs:116-123`, `255-263`); no plaintext or reversible
  material is persisted.
- *Online credential-stuffing / brute-force attacker* — mitigated by per-account
  lockout (`src/lib.rs:221-236`).
- *User-enumeration via timing* — mitigated by spending an argon2 verify on every
  rejection path, including unknown user, disabled, and locked
  (`src/lib.rs:191-210`).

**Out of scope (the caller's / deployment's responsibility):**

- **Authorization decisions.** This crate stores `roles` and returns a `User` with
  them (`src/lib.rs:69-78`); it does not enforce per-request RBAC, session lifetime,
  or revocation. The dashboard API does that.
- **Encryption at rest.** This crate hashes passwords but does **not** encrypt the
  store. Confidentiality of the rest of each user document (username, roles, lockout
  state) is the persistence layer's and the OS's job.
- **Per-IP / global rate limiting and argon2 concurrency capping.** Lockout here is
  *per account*, keyed in the underlying store. Network-level rate limiting and
  bounding concurrent (memory-hungry) argon2 verifications to avoid resource
  exhaustion are the caller's job; the dashboard API does both.

---

## Security mechanisms

### Password storage — argon2id, salted, PHC

- Hashing uses **argon2id** via `Argon2::default()` (`src/lib.rs:101`), whose default
  parameters track current OWASP guidance. Because the parameters live in the one
  shared `Argon2` instance, upgrading the crate raises the cost for all new hashes
  uniformly.
- Every hash gets a **fresh CSPRNG salt** from `OsRng` (`SaltString::generate`,
  `src/lib.rs:118`), so two users with the same password produce different PHC strings
  (verified by the `same_password_hashes_differently` test, `src/lib.rs:373-385`).
- Passwords are stored only as the **PHC string** in `StoredUser::password_hash`
  (`src/lib.rs:56-57`, `255-263`). Plaintext is never written. The `$argon2id$` prefix
  and the absence of the plaintext are both asserted in tests (`src/lib.rs:383-384`).

### Verification — constant-time

`verify_password` parses the stored PHC string and calls argon2's own
`verify_password`, which performs a **constant-time** comparison; a malformed hash
returns `false` rather than erroring the auth path (`src/lib.rs:125-135`).

### Timing-uniformity on rejection paths

The danger is that a request for a non-existent user returns instantly (no hash to
verify) while a real user costs a full argon2 verify, turning latency into a
user-existence oracle. To close this:

- A per-instance **dummy hash** is minted at construction from the *same* `Argon2`
  instance, with its own fresh random salt (`src/lib.rs:84-88`, `102-113`). Because it
  is produced by the same instance, its embedded cost parameters always match those of
  real user hashes — so the dummy verify costs exactly what a real wrong-password
  verify costs, with no drift even if the argon2 defaults change later. The
  `dummy_hash_is_argon2id_and_matches_live_params` test asserts both the `argon2id`
  algorithm and parameter equality with a freshly created real hash
  (`src/lib.rs:328-346`).
- Every rejection path spends a verify before returning:
  - **Unknown user** → `dummy_verify(password)` then `InvalidCredential`
    (`src/lib.rs:192-196`).
  - **Disabled account** → `dummy_verify(password)` then `Disabled`
    (`src/lib.rs:201-204`).
  - **Locked account** → `dummy_verify(password)` then `InvalidCredential`
    (`src/lib.rs:207-210`).
- The dummy plaintext is a fixed placeholder and the dummy salt is independent of any
  account, so a real password can never accidentally validate against it
  (`src/lib.rs:46-50`, asserted at `src/lib.rs:345`).

### Per-account lockout

- Each user document carries a `failed_attempts` counter and an optional
  `locked_until` instant (`src/lib.rs:61-66`).
- On a failed verify the counter increments (saturating). On reaching
  `LOCKOUT_THRESHOLD` (5, `src/lib.rs:41`) it arms `locked_until` to now +
  `LOCKOUT_WINDOW_SECS` (300s, `src/lib.rs:44`) and **resets the counter to 0**
  (`src/lib.rs:221-234`).
- While locked, even the **correct** password is rejected — `is_locked` is checked
  before the verify (`src/lib.rs:206-210`, `291-297`), verified by
  `lockout_after_threshold_blocks_correct_password` (`src/lib.rs:411-434`).
- A successful auth clears `failed_attempts` and `locked_until` if either is set
  (`src/lib.rs:212-219`, `successful_auth_resets_failed_attempts`,
  `src/lib.rs:459-471`).

### No default / shipped credential

`ensure_admin` and `create` both require an operator-supplied password
(`src/lib.rs:168-187`, `239-266`). `ensure_admin` is idempotent: if the account
already exists it is a no-op and the existing password is **not** reset, so calling it
on every boot will not clobber a rotated admin password
(`ensure_admin_creates_then_is_idempotent`, `src/lib.rs:498-512`). No default or
seeded password exists anywhere in the crate.

### Storage-agnostic

`UserStore` holds only an `Arc<dyn PersistenceProvider>` and speaks the
document/collection contract — it never touches SQLite or any concrete database
directly (`src/lib.rs:80-88`). Users live in a `"users"` collection indexed on
`"username"` with the record id equal to the username (`src/lib.rs:37-38`, `90-100`,
`153-166`). The backing store is fully swappable; the tests exercise it against a real
in-memory SQLite store.

---

## Key decisions & rationale

- **Dummy hash minted from the live `Argon2` instance, not a hard-coded constant.**
  A baked-in constant PHC string would silently drift out of sync the moment the
  argon2 defaults (or the crate's chosen params) change, re-opening the timing oracle.
  Minting it from the same instance at construction guarantees the dummy and real
  verify costs stay equal by construction (`src/lib.rs:102-113`).

- **Counter reset to 0 when arming the lock (not left at/above the threshold).**
  If the counter stayed at the threshold after the window expired, the very next
  failure would immediately re-lock — silently degrading a 5-strike policy into a
  1-strike policy. Resetting to 0 means the post-expiry budget is a *full* N strikes.
  This is the subtle case the `lock_window_expiry_restores_full_attempt_budget` test
  guards (`src/lib.rs:227-232`, `436-457`).

- **Verify-then-reject on disabled and locked paths.** A short-circuit return on these
  paths would re-introduce the timing oracle the unknown-user path closes. Both spend
  a dummy verify first (`src/lib.rs:198-210`).

- **Malformed hash → `false`, not an error.** `verify_password` treats an unparseable
  stored hash as a failed verify rather than erroring out the auth flow, so a corrupt
  document degrades to "wrong password" instead of a crash or a distinguishable error
  path (`src/lib.rs:127-134`).

- **Idempotent `ensure_admin` that never overwrites.** Safe to call on every boot
  without risking a rotated password being reset to the bootstrap value
  (`src/lib.rs:168-187`).

---

## Gotchas / watch-outs

- **`AuthError::Disabled` is a distinct variant from `InvalidCredential`.** A disabled
  account returns `AuthError::Disabled` (`src/lib.rs:201-204`), which is *not* the same
  as a wrong-password `InvalidCredential`. If this variant is surfaced verbatim to
  clients it is a mild **user-enumeration oracle** — it confirms "this username exists
  but is disabled." The timing is uniform, but the error *type* is not. The dashboard
  API should fold `Disabled` into a generic credential-failure response at the boundary
  if that disclosure is unwanted.

- **`list()` is unbounded.** It issues `Query::All` and loads *every* user into memory
  (`src/lib.rs:275-283`). This is intended for an Admin-only surface; on a large
  directory it should be paginated/bounded by the caller. Do not expose it on an
  unauthenticated or high-cardinality path.

- **Lockout state is per the underlying store, and is only per-account.** It throttles
  guessing against a *single* account; it does nothing about an attacker spraying one
  password across many accounts, or about resource exhaustion from many concurrent
  argon2 verifies. **Per-IP (and global) rate limiting and argon2 concurrency capping
  are the caller's responsibility** — the dashboard API does both.

- **No encryption at rest.** This crate hashes passwords but does not encrypt the
  store. Everything else in a user document (username, roles, lockout fields) is stored
  as cleartext JSON. At-rest confidentiality is the persistence layer's and the OS's
  job.

- **Authorization is out of scope.** A returned `User` carries roles, but enforcing
  them per request, plus session lifetime and revocation, is the caller's job. This
  crate verifies identity only.

---

[`UserDirectory`]: https://github.com/codepilots/wyrtloom
