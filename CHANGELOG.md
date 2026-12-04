# Changelog — `armature-tenancy`

All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Earlier changes are recorded in the workspace [`CHANGELOG.md`](../CHANGELOG.md).

## [Unreleased]

## [0.9.0] - 2026-12-04

### Changed

- Requires `armature-auth` 0.7, `armature-core` 0.14.
- **Breaking:** replaced `chrono` with `time` 0.3 (`chrono` is unmaintained, RUSTSEC-2026-0543); this crate no longer depends on `chrono` directly. Changed public API:
  - `management::TenantUsage::last_updated`: `Option<chrono::DateTime<Utc>>` → `Option<time::OffsetDateTime>` (UTC).
  - `management::ManagedTenant::created_at` / `updated_at`: `chrono::DateTime<Utc>` → `time::OffsetDateTime` (UTC).
  - The serde wire format is unchanged: these fields are still written byte-for-byte as chrono wrote them (RFC 3339, UTC, `Z`, 0/3/6/9 fractional digits), data stored by earlier versions still loads, and `last_updated` may still be omitted on input.
  - Migration: replace `chrono::Utc::now()` with `time::OffsetDateTime::now_utc()` where you set these fields.

- Raised the MSRV to Rust 1.100 (`rust-version = "1.100"`); the CI MSRV job now checks on 1.100.0.

## [0.8.0] - 2026-10-29

### Changed

- Requires `armature-core` 0.12 (was `0.11`).
- Requires `armature-auth` 0.6 (was `0.5`).

## [0.7.0] - 2026-10-17

### Security

- **H14 — tenant IDOR closed.** `TenantMiddleware` now binds the resolved tenant to the authenticated principal: it requires the verified `armature_auth::UserContext` that `JwtAuthMiddleware` attaches (missing → `401`) and rejects a tenant that is not among the principal's tenants (`403`). Memberships are read from the verified claims in `UserContext::metadata` — the `tenants` claim (array or single string), else `tenant_id` — configurable via the new `TenantMembership`. A caller authenticated for tenant A can no longer reach tenant B by sending `X-Tenant-ID: B`, a different subdomain or path.
- `JwtTenantResolver` no longer base64-decodes the raw `Authorization` header (which accepted forged, unsigned tokens). It reads the claim only from the verified `UserContext`; the claim may be a string or a one-element array.
- `TenantMiddleware` discards any `TenantContext` already present on the request before resolving, so a preset context can never survive.

### Added

- `TenantMembership` (claim layout for principal tenant memberships).
- `TenantMiddleware::public_unverified` for public, unauthenticated per-tenant pages: resolves without principal binding and is documented as *not* an authorization check.
- `TenantContext::is_principal_bound`.

### Changed

- **Breaking:** `TenantMiddleware::new` requires `armature_auth::JwtAuthMiddleware` (or anything inserting a verified `UserContext`) to run first. Migration: register `JwtAuthMiddleware` before `TenantMiddleware` and put the user's tenant ids in a `tenants` claim; use `public_unverified` for anonymous pages.
- **Breaking:** `JwtTenantResolver` resolves only from the verified `UserContext`. Migration: register `JwtAuthMiddleware` first.
- **Breaking:** `HeaderTenantResolver::new` is renamed `HeaderTenantResolver::trusted_internal` to mark that it belongs behind a gateway that sets the header; principal binding still applies.
- `optional` mode only tolerates an *unresolved* tenant; a resolved tenant the principal is not a member of is still rejected with `403`.
- New dependency on `armature-auth` 0.4 (default features off). `base64` is now a dev-dependency only.

## [0.6.0] - 2026-09-15

### Changed

- **Breaking:** requires `armature-core` 0.10 (was `0.9`); its types appear in this crate's API, so the requirement change is breaking here and the minor moves. Part of the `armature-core` 0.10 release train.
- Bumped `tokio` to `1.53`, `regex` to `1.13`, `base64` to `0.23`, and `uuid` to `1.26`. No source changes were needed; the crate's use of these dependencies (`base64::Engine`, `regex::Regex`, `uuid::Uuid::new_v4`) is unaffected by the version bumps.

## [0.5.0] - 2026-08-05

### Changed

- **Requires `armature-core` 0.9 (breaking).** The requirement moved `0.8` →
  `0.9`. `armature-core 0.9.0` itself moves `armature-h1` across a breaking
  0.x boundary; because `armature-core` types appear in this crate's own
  public API, the requirement change is breaking here too and the minor moves
  with it. Under Cargo's 0.x caret rules the 0.8 and 0.9 types are distinct
  and do not unify, so a consumer holding an `armature-core 0.8` type cannot
  pass it to this crate. Part of the `armature-core 0.9.0` release train; see
  `armature-core`'s CHANGELOG for the publish order.

## [0.4.1] - 2026-08-04

### Fixed

- Requirements on sibling armature crates name a minor instead of `0`. Under
  Cargo's 0.x rules `version = "0"` matches any release ever made, and edition
  2024 selects the MSRV-aware resolver, so a consumer declaring an older
  `rust-version` was handed the oldest version satisfying it — resolving
  `armature-core = "0"` on Rust 1.89 produced `armature-core 0.2.3` while an
  explicit `armature-core = "0.8"` elsewhere in the same graph pulled 0.8.2.
  Two copies of core, and a build failing on symbols the older one lacks. Each
  0.x minor in this family is a breaking change, so the requirement now names
  one. No API change.
