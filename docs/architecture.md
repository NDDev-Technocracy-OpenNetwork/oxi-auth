# Architecture

## Workspace Layout

Use the seven library crates from [one Git checkout](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth). See the [installation guide](connect.md).

- `crates/oxi-auth-rls` provides the host application's tenant and system transaction types.

- `crates/oxi-auth-core` — Zero-I/O pure domain models, state transitions, cryptography, DTOs, and typed hexagonal ports.
- `crates/oxi-auth-pg` — PostgreSQL store: `AuthDb` transactions, row isolation, migrations, session authority, roles and delegations, contacts and account recovery, security letters, one-time state and counts of attempts, consents, audit log, and event outbox.
- `crates/oxi-auth-valkey` — Optional Valkey (9.2 or newer) that makes counting attempts cheaper; everything works without it.
- `crates/oxi-auth-providers` — Pooled async OAuth/OIDC/GitHub/Apple/Telegram, WebAuthn Level 3 Passkeys, templated mail over SMTP or Resend, `LetterCourier`, `KeyFile` signing-key reload, a local breached-password file, and bounded Tokio Argon2id adapters.
- `crates/oxi-auth-journal` — Optional erasure journal in an S3-compatible storage on another machine, for a project without one of its own.
- `crates/oxi-auth-axum` — Embeddable Axum router (`build_auth_routes`, `build_router`), typed extractors, `CrossSiteProtection`, OpenAPI DTOs, and panic-free room handlers.
- `apps/oxi-auth-server` — Standalone composition root with multi-`kid` SOPS/tmpfs key reload, structured stderr telemetry, truthful `/readyz`, graceful `SIGTERM` shutdown, and maintenance CLI commands (`bootstrap`, `migrate`, `breach-file`, `revoke-key`, `rewrap-secrets`, `account`, `check-contacts`) (`publish = false`).
- `tests/compat` — Neighbouring-release rolling-upgrade and rollback compatibility harness (`publish = false`).
- `examples/host` — Standalone runnable host project (`pedal` and `trails`) quoted verbatim by `docs/connect.md` and checked by `examples/host/pedal/tests/guide.rs`.

## Access tokens

The server issues tokens, publishes keys and checks live sessions. [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify) owns the contract, shared vectors and verification in all nine languages. The domain crate uses `oxi-auth-verify-core` without I/O. Axum delegates Bearer extraction to `oxi-auth-verify` and maps its refusals to the auth HTTP contract. Embedded routes use the current key ring and clock. Independent services load the public keys over HTTPS.

The [live harness](live-harness.md) exercises the released verifier examples against this server.

## Database Layer (`oxi-auth-pg`)

- **Modes.** `db.tenant_*` sees one organization, `db.identity_*` serves sign-in, recovery, and erasure. Each is a database role without login, switched on for one transaction. `AuthTx<Tenant>` and `AuthTx<Identity>` are different types, so an operation says in its signature which mode it needs.
- **Operations take a transaction.** Write `fn create_user(tx: &mut AuthTx<'_, Identity>, ..)` and let the port implementation open and commit. Then the same operation works inside a transaction of a project (`in_identity`, `in_tenant`).
- **What works once** is used up in a transaction of its own (`OneTimeStore`), so a rollback of the project cannot bring back a code or an attempt. The only exception is `redeem_address_proof`: it runs in the transaction that creates the person, and a rollback undoes both. Do not extend it to anything a stranger can guess.
- **One registry.** Every table is listed in `src/schema.rs` with its rights. Migrations only create tables; `migrate` derives rights and row rules from the table registry, and the server refuses to start when the database differs. A change of the registry always ships together with a migration: an older release recognizes a newer database only by unknown migrations.
- **Columns.** `Rights::Change` lets the tenant mode update only the named columns and insert nothing. `Table::hiding` names the columns a sign-in is proved with: the tenant mode writes them and never reads them, not even through `EXCLUDED`. Such a table lists every column as visible or hidden, so a new column needs a decision. A table without `tenant_id` gets its row rule from `Table::related`. A `SECURITY DEFINER` function works as the owner of the tables, and under `FORCE ROW LEVEL SECURITY` the owner sees nothing: `Table::helped` gives it a rule for the tables it reads.
- **What later releases may change.** An older release keeps running next to a newer one, so what is closed to the tenant mode stays closed: a table with `Rights::None`, a hidden column. A newer release may add columns and widen rights that are already open.
- **Migrations.** One file per room or change, named by time (`YYYYMMDDHHMMSS_room.sql`), starting with `SET LOCAL lock_timeout`. No table owner is a superuser, so a data change needs `NO FORCE ROW LEVEL SECURITY` before it and `FORCE` after it in the same file; without that the migration fails. Keep released migrations immutable and add a file for each change.
- **SQL.** List the columns. `SELECT *` and `RETURNING *` are rejected by `just check`, as are migrations `squawk` finds dangerous.
- A host can use `oxi-auth-rls` for its own tenant transactions and lend a transaction through `TenantTx::lend_transaction`. Inside that transaction `oxi-auth-pg` uses its own tenant and identity roles and row security policies. The host gets its original role back when the loan ends.
- **Tests** live in `tests/database/` and run in the workspace test binary with one container: `cargo test -p oxi-auth-pg --lib database_tests::nested`.

## Order of Locks

Every operation takes its locks in this order and never goes back:

1. the queue of the organization; of several the smaller id first;
2. the person; of two people the one with the smaller id first;
3. the membership;
4. the place;
5. the session;
6. the subject of a delegation.

An import from an older system first waits for its turn among the imports (`src/store/import.rs`), before the queue of the organization.

For a project write authorized by an operator key, take the organization queue first, then the shared operator-key lock before locking any rows. Key issuance, replacement, revocation and recovery take the exclusive operator-key lock. The shared lock lasts through the outer transaction, including after a successful return from `in_tenant`. Key expiry is evaluated when access is checked.

An operation may skip a step. Two operations that follow the order cannot wait for each other in a circle.

The queue is `AuthTx::change_rights` for whoever changes rights and `AuthTx::rely_on_rights` for whoever writes on the strength of them (`src/organization.rs`). Nobody locks the row of an organization: under a stream of others a change waited for minutes. A person is locked with `FOR NO KEY UPDATE`, because `FOR UPDATE` would stop every insert of a row that points at them. An external account nobody has yet has no row to lock, so its first sign-in takes an advisory lock between the queue and the person (`src/store/external.rs`).

A project holds people in its own transaction with `store::hold_person_here` (`FOR SHARE`). Whatever closes a record, joins it, or changes who a number leads to must change the row of the person first, otherwise it does not wait for the project.

## Joined Records

Two records of one person are joined and separated only by `store::merge` and `store::separate`; what goes over and what comes back is decided in `oxi_auth_core::merge`, which says it in its first page.

- `person_merge` keeps the whole record of a merge as JSON with the number of its format. It is closed to the tenant mode for good, and an organization never learns that its member was joined.
- A new table with `person_id` needs an answer: does the row go over with the person, stay behind, or is it closed? Rows that belong to a membership go over with it. What signs in, sends codes, or lets an agent work is closed at the joined record.
- A new column that a merge changes needs a new kind of `Change`. An older release then refuses to undo such a merge instead of forgetting half of it.
- Every command that sets the status of a person or a membership writes `status_changed_at`, also when the status stays the same: otherwise an undo would lift a block somebody has put again.

## Neighbouring Releases (`tests/compat`)

A release is rolled out next to the previous one and may be rolled back, so both work on one database.

- `just compat` builds the newest earlier release tag and this commit. Both servers continue each other's sessions and service tokens, then the old one works alone, then the new one returns. Without an earlier public tag, the harness compares this checkout with a copy containing `probe.sql`.
- Between the two migrations the schema is compared. A lost column, right, or rule, a new demand on an old table, and deleted rows fail the check. A room that stores something new adds it to `exchange` in `tests/compat/tests/mixed.rs`.
- **Removing something takes two releases:** the first one stops using it, the second one drops it and names it in the migration: `-- oxi-auth:expand-contract person.nickname`. A mark allows exactly the table or column it names, and a mark that covers nothing fails too.

## One File per Room

Parallel work stays in separate files. A room has the same name in every crate where it exists:

- `crates/oxi-auth-core/src/ports/<room>.rs` and `crates/oxi-auth-core/src/dto/<room>.rs` — ports and DTOs, re-exported from `ports` and `dto`.
- `crates/oxi-auth-pg/src/store/<room>.rs` — the port implementation with its SQL and row decoding.
- `crates/oxi-auth-axum/src/rooms/<room>.rs` — handlers and the room's own `routes()`; helpers used by several rooms live in `rooms/shared/`.
- `crates/oxi-auth-axum/tests/rooms/<room>.rs` — HTTP tests of the room. All rooms are one test binary with one PostgreSQL and one Valkey container; every test starts with `TestEnv::start()` and gets its own database and key prefix. Run one room with `cargo test -p oxi-auth-axum --test http_integration rooms::services`.
