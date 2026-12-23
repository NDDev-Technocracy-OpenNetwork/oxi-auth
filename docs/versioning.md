# Versioning and safe upgrades

The signed `v1.0.0` tag establishes the compatibility baseline for the server,
the seven Rust crates and the React package. Development snapshots identified
as `v0.2.1` preceded this baseline. At the first tag, `just compat` compares
the source with a copy containing a probe migration. Subsequent releases
exercise the preceding public tag on the same database.

## 1.0 acceptance criteria

The [six-place example](connect.md#one-sign-in-for-six-places) and its [integration tests](../crates/oxi-auth-axum/tests/rooms/site_switch.rs) must pass before 1.0. Verify one staff sign-in, one session, separate permissions per place and no transferred step-up. Reject a replay, concurrent second redemption, wrong destination, wrong browser, expired code, missing permission and a pending visit after logout or revocation. Verify that all previously opened places close with the session. Repeat the flow in a browser against the integrated host application.

## 1. Release units and baseline

The seven library crates share a single [Git source](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth) and workspace version.

`oxi-auth-core`, `oxi-auth-rls`, `oxi-auth-pg`, `oxi-auth-valkey`, `oxi-auth-providers`, `oxi-auth-journal`, `oxi-auth-axum`.

The standalone `oxi-auth-server` binary uses the same checkout. The React package lives
in [packages/oxi-auth-react](../packages/oxi-auth-react). The independent
[oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify) project supplies the Rust verifier and core
at Git tag `v0.4.0` and the examples for all nine languages.

Within 1.x we preserve existing public Rust calls, React exports and TypeScript
types, HTTP v1 request and response contracts, refusal codes and access-token
semantics. Compatible additions may ship in minor releases. Clients should
allow additional response fields and handle unfamiliar refusal codes safely.
Breaking changes require a major release. The server and the immediately
preceding stable release must be able to share a database during rollout
and rollback. The 1.0 server is tested with the 0.4.0 verifier for token
validation, key rotation and logout. The verifier follows its own release
cycle. A new verifier version requires a new interoperability check.

## 2. Semantic Versioning

The [Semantic Versioning](https://semver.org/spec/v2.0.0.html) policy below covers both pre-1.0 and stable releases.

| Surface | Allowed in `patch` (`0.2.Z` / `1.Y.Z`) | Allowed in `minor` (`1.Y.0`) | Requires `major` (`X.0.0`, or documented `0.Y.0` before `1.0.0`) |
| --- | --- | --- | --- |
| Rust crate API (`pub` items) | Bug fixes, security hardening, performance fixes, internal refactors keeping every `pub` signature unchanged | Additive `pub` types, methods, `AuthBuilder` setters with safe defaults, non-breaking trait default methods, additive getters on `AuthRouterState` (still strictly zero `pub` fields) | Removing or changing any `pub` signature, enum variant, error variant, or trait bound; dropping deprecated APIs |
| HTTP API (`/v1/auth/*`) | Bug fixes, stricter abuse/DoS bounds that reject malformed inputs, additive headers (`Cache-Control: no-store`, security headers) | New `/v1/auth/*` routes, optional request fields (`#[serde(default)]`), additive response fields, new refusal codes in `docs/refusals.md` | Removing or renaming a `/v1/auth/*` route, changing a refusal code's meaning, making an optional request field required, or removing/changing the type of a response field (moves to `/v2/auth/*`) |
| OpenAPI 3.1 & TypeScript DTOs (`ts-rs`) | Documentation text improvements, non-breaking validation fixes | New DTO types and optional fields (`#[ts(optional)]` / `#[ts(optional = nullable)]`); zero `any`, zero `bigint`, deterministic file set | Removing or renaming exported DTOs or fields, changing TS/JSON field types |
| Telemetry events (`docs/events.md`, `docs/operations.md`) | Bug fixes in emission conditions; adding a new named event only for a newly guarded failure mode | Adding new named events with allowlisted fields (`error_category`, `status_class`, `route_template`, `trace_id`) | Never rename or repurpose any existing event name in `docs/events.md` (including every `error`/`warn` alert name in `docs/operations.md`); a new failure mode always gets a new constant name |
| `PermissionCatalog` & `RoleTemplate` | Fixing catalog validation bugs | Adding new permission codes, moving obsolete codes to `retired`, bumping starter `RoleTemplate` `version`, changing `performers` or `confirmation` | Changing `scope` or `implies` of any released permission code, or deleting a released code instead of retiring it (refused by `migrate` and startup) |
| PostgreSQL schema & migrations | Additive non-blocking indexes, additive nullable/defaulted columns, RLS/privilege repair idempotency | New tables registered in `schema.rs`, additive nullable/defaulted columns, widening already-open tenant rights, dropping an unused object marked `-- oxi-auth:expand-contract` after one full release | Dropping or renaming live tables/columns, altering column types, adding `NOT NULL` without default, tightening constraints on existing tables, or exposing a previously `Rights::None` table or `Table::hiding` column to `auth_tenant` |
| Token & cryptographic formats | Constant-time/parser hardening within the same profile | Additive envelope versions that still decrypt previous versions during migration; additive JWKS key stages | Dropping decryption/verification support for an active envelope version or changing the `at+jwt` access-token contract |

Pre-1.0 (`0.Y.0` before `1.0.0`): breaking Rust crate API changes are permitted only on a `0.Y.0` bump, must be documented under `### Breaking Changes` in `CHANGELOG.md`, and must still preserve database rolling-upgrade compatibility with the immediately preceding release (`just compat`). Once `1.0.0` is released, breaking changes are restricted strictly to `major` (`2.0.0`, `3.0.0`, ...).

## 3. HTTP API, OpenAPI 3.1, TypeScript, and telemetry stability

1. **Encapsulated router state:** `AuthRouterState` has strictly zero `pub` fields (`crates/oxi-auth-axum/src/state.rs::auth_router_state_has_no_public_fields`). Host applications construct it through `AuthBuilder` and read capabilities through accessor methods, allowing internal state evolution without breaking callers.
2. **Refusal codes (`docs/refusals.md`):** machine-readable `error` codes retain their meaning permanently across releases. Clients must display unknown codes as generic refusals so new codes can be introduced in `minor` releases. The human-readable `message` field is for developers and is not a machine contract. Enforced in CI by `refusals_doc_matches_all_http_error_codes_and_statuses` and `direct_http_auth_error_literals_in_axum_are_documented`.
3. **OpenAPI 3.1 (`oxi_auth_axum::openapi()`):** every route mounted by `build_auth_routes` / `build_router` is verified against the OpenAPI 3.1 document (`every_registered_route_is_documented_in_openapi`, `live_router_methods_match_openapi_and_no_openapi_route_is_exposed`). The specification is exported via the workspace or `oxi-auth-server openapi` and is never served over HTTP.
4. **TypeScript DTO contracts (`ts-rs`):** every public struct and enum in `oxi_auth_core::dto` implements `TS + ToSchema + Debug` with identical TypeScript and OpenAPI schema names, zero `any`, zero `bigint` (`with_large_int("number")`), valid relative imports, and byte-for-byte deterministic output (`crates/oxi-auth-core/tests/ts_bindings.rs`).
5. **Telemetry event catalog (`docs/events.md` & `docs/operations.md`):** every constant event name in `docs/events.md` (with every `error`/`warn` operational alert mapped 1:1 to `docs/operations.md` section 4, plus `info` and `debug` events) is a permanent alerting contract. Existing names are never renamed or given a different meaning. Structured fields are restricted to the OTLP allowlist under strict compliance profiles (`apps/oxi-auth-server/tests/events.rs`).
6. **Access tokens.** Keep both Git dependencies and the host example on the same reviewed [oxi-auth-verify tag](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/tree/v0.4.0). Refresh both Cargo lockfiles. Run `just verifiers-live` and `cargo test --locked -p oxi-auth-axum`.

## 4. Database expand-contract rule

Released migration files in `crates/oxi-auth-pg/migrations/` are immutable. Every schema change ships as a new SQL file following the timestamped `YYYYMMDDHHMMSS_name.sql` convention and beginning with `SET LOCAL lock_timeout = '2s';` (enforced by `squawk`). `just check-hygiene` rejects filenames not starting with a numeric version prefix (`^[0-9]+_`), rejects duplicate numeric prefixes (after stripping leading zeros), lints all migrations plus negative fixtures in `crates/oxi-auth-pg/tests/bad_migrations/` with `squawk`, and enforces the `SELECT *` / `RETURNING *` ban below.

### Safe single-release changes (Expand)

- Adding a new table and registering it in `crates/oxi-auth-pg/src/schema.rs` (`TABLES`) with explicit `tenant` / `identity` `Rights`, `Table::hiding` (if storing credentials/secrets), `Table::related` / `Table::helped` (where required), and `.personal()` (if referencing `person`, plus its erasure `Treatment`).
- Adding nullable columns or columns with a safe `DEFAULT` so the older release can continue inserting rows without naming the new column.
- Adding covering indexes on foreign keys without holding long exclusive locks (checked by `squawk` and `database_tests::migrations_contract::foreign_keys_are_indexed_or_explicitly_documented`).
- Any data backfill inside a migration must temporarily disable `FORCE ROW LEVEL SECURITY` (`ALTER TABLE ... NO FORCE ROW LEVEL SECURITY`) and re-enable `FORCE ROW LEVEL SECURITY` in the same file because the table owner is non-superuser (`NOSUPERUSER NOBYPASSRLS`).

### Forbidden single-release changes

- **`SELECT *` and `RETURNING *`:** strictly forbidden across `crates/*/src`, `apps/*/src`, and `crates/oxi-auth-pg/migrations` (`just check-hygiene`, matching both bare `*` and table-qualified `alias.*` forms case-insensitively across newlines). Every query must list columns explicitly so adding a column never breaks a neighbouring release inside a transaction.
- **Destructive or narrowing DDL:** dropping or renaming a table or column, changing column types, adding `NOT NULL` without a default, dropping a default, adding `CHECK` / `UNIQUE` / `FOREIGN KEY` constraints that reject writes from the previous release, disabling RLS, or deleting live rows.
- **Opening closed secrets:** a table with `Rights::None` or a column listed in `Table::hiding` stays closed to `auth_tenant` across all later releases.
- **Unregistered tables or drifted privileges:** `migrate` derives grants and RLS policies exclusively from `schema.rs`, and server startup refuses to boot if any table, column, privilege, RLS policy, or `SECURITY DEFINER` function (`search_path`, `PUBLIC EXECUTE`) deviates (`every_deviation_is_named_and_stops_the_start`, `migrations_contract`).

### Removing a table or column (two-release Contract)

1. **Release `N` (Stop using):** remove all reads and writes of the table or column from application code while keeping the database object intact so release `N-1` can run alongside release `N` and survive a rollback.
2. **Release `N+1` (Drop with explicit mark):** drop the unused object in a new migration and authorize it with one SQL comment mark per line:

   ```sql
   -- oxi-auth:expand-contract person.nickname
   ```

   In `tests/compat` (`tests/compat/src/lib.rs`), each `-- oxi-auth:expand-contract <object>` mark matches either the exact object name (for example `person.nickname`, `erasure_person`, or a function signature) or a dot-separated prefix (`<table>` covers `<table>` and every `<table>.<part>`, whereas `<table>.<part>` covers only that column, constraint, index, policy, or trigger). `tests/compat` fails if any breaking schema delta is unmarked or if any mark covers zero breaking deltas.

## 5. Neighbouring-release compatibility (`just compat`)

Every release `N` is deployed next to release `N-1` and must allow rollback to `N-1` without downtime or data loss. `just compat` (`tests/compat/run.sh`) builds the newest earlier release tag (or pairs this commit with `tests/compat/probe.sql` when no earlier tag exists) and the current commit, then verifies four live phases against one shared PostgreSQL database (and Valkey):

1. **Old alone (`N-1`):** runs `migrate`, starts `N-1`, and runs the baseline exchange creating live state across sessions, refresh rotation/theft/logout, service access keys and service tokens, roles and `/v1/auth/can` + `/v1/auth/rights`, contacts, email OTP verification, account recovery and security letters, `requires_second_factor` invitations, linked OAuth accounts, refusal brake capping, TOTP and sealing-key `SIGHUP` rotation with `rewrap-secrets`, trusted networks/computers, paginated and NDJSON audit export, step-by-step erasure with `hold_person_here`, record merges/separations, and screen PINs.
2. **Mixed rollout (`N-1` + `N`):** `N` runs `migrate` on the live `N-1` database (checked against `tests/compat` breaking-change rules and `-- oxi-auth:expand-contract` marks); both servers run simultaneously and execute bidirectional exchanges (`N-1 -> N` and `N -> N-1`) covering sessions, refresh rotations, access tokens, service tokens, older-release role edits preserving unknown newer permissions, TOTP rewrap, audit pagination, `hold_person_here`, merges/separations, screen PINs, and erasures.
3. **Rollback (`N-1` alone):** both servers stop gracefully (verifying `auth.refusals_counted` refusal-brake flushes), `N-1` runs `migrate` (verifying `applied = []`, `database_is_newer`, and `unmentioned_permissions`), refreshes sessions from before and during `N`, and runs the full exchange on the migrated database.
4. **Roll-forward (`N` returns):** `N` runs `migrate` (verifying zero schema drift), starts alongside `N-1`, refreshes both sessions, and runs bidirectional exchanges (`N -> N-1` and `N-1 -> N`), followed by graceful shutdown brake-flush verification.

CI runs the compatibility contract and the live exchange. Run `just compat` to repeat the exchange.

**PostgreSQL major version upgrades:** after upgrading PostgreSQL itself to a new major version, run `oxi-auth-server migrate` once before restarting servers so persisted RLS policy text matches the new PostgreSQL deparse format.

## 6. Key compatibility across upgrades and rotations

All key material is stored in the SOPS/tmpfs JSON keyring (`OXI_AUTH_KEYRING_FILE`) and reloaded atomically on `SIGHUP` without dropping active requests (`ten_rapid_sighups_under_load_rotate_keys_with_zero_500s_and_preserve_overlap`). Corrupt or incomplete reloads fail closed and keep the previous active key rings intact.

### `sealing_keys` and `rewrap-secrets`

- Sealed secrets (such as TOTP seeds) use v2 HKDF-SHA256 + AES-256-GCM envelopes bound to `deployment_realm` (`OXI_AUTH_DEPLOYMENT_REALM`). The realm identifier must never change for a live deployment.
- Each `key_id` maps permanently to one key value; reusing a `key_id` with different bytes is refused at startup and `SIGHUP` (`key_file_key_refused`).
- **Safe rotation:**
  1. Add the new key as `active_key_id` and move the old key to `overlap_keys`, then send `SIGHUP` to every replica. New secrets seal under the new key while both keys decrypt existing secrets.
  2. Run `oxi-auth-server rewrap-secrets --deployment-realm <realm>` (batched, interruptible, idempotent) until `rewrap-secrets --check` reports `other_keys_remaining == 0` (this also purges expired pending TOTP enrollments holding old keys).
  3. Remove the old key from `overlap_keys` and send `SIGHUP`. Removing a key that still encrypts any stored row is refused with the exact remaining count.

### `refresh_keys` overlap

- Refresh tokens are stateless HMAC-derived credentials built from `session.refresh_salt`, rotation counter, site origin, and a key from `refresh_keys`.
- **Safe rotation without dropping live sessions:**
  1. Add the new key to `overlap_keys` on every replica and send `SIGHUP`.
  2. Promote the new key to `active_key_id` while keeping the previous key in `overlap_keys` for at least the maximum session lifetime (`absolute_ttl`, default 30 days) and send `SIGHUP`.
  3. After all sessions issued under the old key have expired or rotated onto the new key, remove the old key from `overlap_keys` and send `SIGHUP`. Removing an active overlap key immediately signs out sessions whose last refresh token used it.

### `signing_keys` (`access_jwt` and `id_jwt`) rotation

- PostgreSQL `signing_keys` is the single authority across all replicas (`staged -> active -> retired -> revoked`, strictly monotonic, immutable public key per `kid`, disjoint `kid`s between `access_jwt` and `id_jwt`). Every replica polls `signing_keys` every 5 seconds.
- **Safe rotation without dropping live sessions:**
  1. Add the new key's public material to `staged_public_keys` and send `SIGHUP` to every replica. The key is published immediately at `/.well-known/jwks.json` (or `/.well-known/id-token-jwks.json`).
  2. Wait at least **310 seconds** (exceeding the 300-second verifier JWKS cache TTL).
  3. Promote the new key to `active_kid` / `active_seed_hex` and send `SIGHUP` (or roll out the new release).
  4. The previous key moves to `retired` automatically: its tokens stay valid, and an older release kept for rollback may continue signing with it for 24 hours (accepted by verifiers for 25 hours 5 minutes total). If step 1 was skipped, a newly started copy delays signing and answers `503` on `/readyz` (`new_key_waits`) until the 310-second publication window elapses.
- **Emergency revocation:** add a replacement key (`SIGHUP`) and run `oxi-auth-server revoke-key --kid <kid>`. Every replica rejects the revoked key within seconds and promotes the waiting replacement immediately; revocation is irreversible.
- **Two-step ML-DSA (`ML-DSA-44` / `ML-DSA-65`, RFC 9964 `AKP`) upgrade rule:**
  - An `EdDSA`-only keyring omits `"alg"` on serialization so EdDSA-only binaries with `deny_unknown_fields` remain 100% compatible during the binary rollout phase.
  - **Step 1 (Upgrade binaries first):** upgrade all `oxi-auth-server` replicas (and all `oxi-auth-verify` consumers to `0.4.0+`) to an ML-DSA-capable release while keeping `OXI_AUTH_KEYRING_FILE` on `EdDSA`-only (without `"alg"` fields).
  - **Step 2 (Introduce ML-DSA keys only after Step 1 completes):** once every replica and verifier supports RFC 9964 `AKP`, stage and activate `ML-DSA-44` or `ML-DSA-65` keys via normal 310-second pre-publication (`SIGHUP`).
  - **Rollback boundary:** after an ML-DSA key is written into PostgreSQL `signing_keys` or activated in the keyring, rolling back to a EdDSA-only binary is **not possible** without first rotating back to an `EdDSA`-only keyring (omitting `"alg"`), waiting for ML-DSA tokens to expire, and clearing ML-DSA key rows from `signing_keys` (pre-PQC binaries reject `"alg"` via `deny_unknown_fields` and expect strictly 32-byte Ed25519 public keys).

## 7. Rolling upgrade sequence

See [docs/operations.md](operations.md) for full runbooks and CLI flags. Every standard upgrade follows this order:

1. Read `CHANGELOG.md` for any new environment variables, `PermissionCatalog` additions, or key-ring requirements.
2. Back up PostgreSQL (and confirm `OXI_AUTH_ERASURE_BASE_MARK` and S3 erasure journal health if enabled).
3. Run `oxi-auth-server migrate` with the new binary against the live database while `N-1` replicas keep serving traffic.
4. Roll out `N` replicas one by one, confirming `/readyz` returns `200` on each replica before draining the next `N-1` replica (`SIGTERM` drains in-flight requests cleanly).
5. Run `oxi-auth-server check-contacts` if phone/email normalization dependencies changed.
6. Keep `N-1` ready for rollback during the rollout window; if rolling back, stop `N` and route traffic back to `N-1` without downgrading the database schema.
