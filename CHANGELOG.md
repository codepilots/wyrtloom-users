# Changelog

All notable changes to `wyrtloom-users` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `UserStore::set_password`: replace a user's password and lift a lockout.

## [0.1.0] - 2026-06-14

### Added

- Initial `UserStore` implementing `wyrtloom_core::users::UserDirectory` over an
  injected `Arc<dyn PersistenceProvider>` — storage-agnostic, no direct SQLite.
- argon2id password hashing with a per-user CSPRNG salt, stored as a PHC string;
  plaintext is never persisted.
- Uniform-timing authentication: the unknown-user path runs an argon2 verify
  against a dummy hash minted at construction with the live argon2 parameters, so
  account existence is not exposed via timing even if the argon2 defaults change.
- Per-account lockout/backoff: after `LOCKOUT_THRESHOLD` (5) consecutive failures
  an account locks for `LOCKOUT_WINDOW_SECS` (300s); counters live in the user doc.
  The failure counter is reset when the lock is armed so each post-expiry window
  starts with a fresh attempt budget (no one-strike re-lock degradation).
- `ensure_admin(username, password)` bootstrap helper — idempotent, and ships **no**
  default password (the operator must supply one on first run).
- Test suite (11 tests) over a real in-memory `wyrtloom_store_sqlite::SqliteStore`.
