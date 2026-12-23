Part of the **oxi** open-source family ([oxi-auth](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth) and [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify)).

# oxi-auth

See the [project map and deployment checklist](docs/project-map.md) for the files to keep, first staff sign-in, site switching, rollback and database recovery. The stable release is [v1.0.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/releases/tag/v1.0.0). Changes on `main` do not update an installed application.

## Stable release

Download [Oxi Auth 1.0.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/releases/tag/v1.0.0) for the Linux x86_64 server, the separate React package and checksums. The server is tested on Ubuntu 24.04 with glibc. Other server platforms are unverified. Use the signed Git tag `v1.0.0` for the seven Rust libraries. The default verifier is [Oxi Auth Verify 0.4.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0).

Verify the tag in a source checkout with your trusted signing key. In a clean download directory, verify the provenance of the two archives and the checksum list before checking the files.

```sh
set -eu
git tag -v v1.0.0
mkdir oxi-release && cd oxi-release
gh release download v1.0.0 --repo NDDev-Technocracy-OpenNetwork/oxi-auth
for file in oxi-auth-server-v1.0.0-x86_64-unknown-linux-gnu.tar.gz oxi-auth-react-v1.0.0.tgz SHA256SUMS; do
  gh attestation verify "$file" --repo NDDev-Technocracy-OpenNetwork/oxi-auth --source-ref refs/tags/v1.0.0
done
sha256sum --check --strict SHA256SUMS
```

For a source build, check out `v1.0.0` and run `cargo build --release --locked -p oxi-auth-server` on the tested platform. For React 19, run `bun add ./oxi-auth-react-v1.0.0.tgz` in your application. Read the [upgrade notes](CHANGELOG.md) and [connection guide](docs/connect.md) before deployment.

[![CI](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/actions/workflows/ci.yaml/badge.svg)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/actions/workflows/ci.yaml)
[![CodeQL](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/actions/workflows/codeql.yaml/badge.svg)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/actions/workflows/codeql.yaml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Pure-Rust hexagonal authentication, session management, OAuth 2.1/OIDC, WebAuthn Level 3 Passkeys, TOTP 2FA, Email/Phone OTP, M2M `client_credentials`, place-scoped roles and permissions, agent delegations, contacts and account recovery, security letters, consents, erasure, audit log, and PostgreSQL 19 multi-tenant RLS guards.

Use `oxi-auth` as embeddable Rust library crates alongside your Axum application or run the optional standalone `oxi-auth-server` binary. For services that only verify access tokens across Rust, Go, Python, TypeScript, and other languages without touching the auth database, use the companion verifier repository [`oxi-auth-verify`](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify).

- **Embedding guide:** [docs/connect.md](docs/connect.md) (backed by runnable [`examples/host`](examples/host))
- **Operations runbook:** [docs/operations.md](docs/operations.md)
- **Security invariants:** [docs/invariants.md](docs/invariants.md) and [docs/threat-model.md](docs/threat-model.md)
- **Architecture & locks:** [docs/architecture.md](docs/architecture.md)
- **Operator door (disabled by default):** [docs/operator-role.md](docs/operator-role.md)
- **Telemetry events & refusal codes:** [docs/events.md](docs/events.md), [docs/refusals.md](docs/refusals.md)
- **Versioning & upgrade policy:** [docs/versioning.md](docs/versioning.md)

## Workspace Crates & Packages

| Crate / Package | Responsibility |
|---|---|
| `crates/oxi-auth-core` | Pure zero-I/O domain core: principals, Ed25519 and ML-DSA `at+jwt` + isolated ID tokens, HKDF-AEAD sealed secrets bound to `deployment_realm`, stateless counter-based refresh tokens, Argon2id + breach/weak-word password gate, TOTP/recovery codes, OAuth/Telegram verification, place-scoped RBAC with last-owner protection, agent delegations, consent/erasure state machines, and typed ports. |
| `crates/oxi-auth-rls` | Database-enforced PostgreSQL 19 multi-tenant RLS transaction guards (`RlsPools`, `TenantTx`, `SystemTx`, `lend_transaction`) with cross-tenant isolation verification helpers and full PostgreSQL 19 isolation tests. |
| `crates/oxi-auth-pg` | PostgreSQL 19 store in its own schema and migration journal (`_oxi_auth_migrations`), dual `tenant`/`identity` roles with `ENABLE` + `FORCE ROW LEVEL SECURITY`, host-transaction interop (`in_tenant` / `in_identity`), append-only consents and partitioned `audit_log`, recovery, delegations, and outbox delivery. |
| `crates/oxi-auth-valkey` | Optional attempt-counter accelerator on Valkey 9.2+ (`INCREX`) with automatic 15-minute fallback to PostgreSQL. |
| `crates/oxi-auth-providers` | Async `rustls` + `aws-lc-rs` OIDC JWKS cache, Google/Apple/Telegram/GitHub OAuth adapters, WebAuthn Level 3 Passkeys, templated multilingual mail (SMTP / Resend) with `LetterCourier`, multi-`kid` `KeyFile` reload, local zero-egress breached-password filter, and bounded Tokio Argon2id worker pool. |
| `crates/oxi-auth-journal` | Optional S3-compatible signed hash-chain erasure journal for isolated disaster-recovery replay. |
| `crates/oxi-auth-axum` | Embeddable Axum 0.8 router (`build_auth_routes`, `build_router`), encapsulated `AuthRouterState` (`AuthBuilder`), typed extractors (`AuthPrincipal`, `InteractiveUserExtractor`, `RequireFreshAuth`, `EvenLockedPrincipal`, `KeyCaller`, `TokenVerifier` and `LocalJwksPrincipal`), OpenAPI 3.1 (`openapi()`), `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies, cross-site request protection, optional Unix-socket `OperatorDoor`, and zero-PII HTTP telemetry middleware. |
| `apps/oxi-auth-server` | Standalone server binary and maintenance CLI (`bootstrap`, `migrate`, `doctor`, `openapi`, `breach-file`, `revoke-key`, `operator-key`, `rewrap-secrets`, `account`, `check-contacts`, `recover`). |
| `packages/oxi-auth-react` | Headless React 19 hooks, state machines, i18n bundles, and typed HTTP client (`zero` runtime dependencies). |

## Fail-Closed Startup Requirements

Set the realm, issuer and audience explicitly. Both `AuthBuilder::preflight()` and `build()` require all three. Run `oxi-auth-server doctor --json` with the same settings as the server.

- `--deployment-realm` / `OXI_AUTH_DEPLOYMENT_REALM` (bound into HKDF-AEAD key derivation and AAD for sealed secrets)
- `--issuer` / `OXI_AUTH_ISSUER` (HTTPS `iss` claim in issued tokens)
- `--audience` / `OXI_AUTH_AUDIENCE` (target `aud` claim for access tokens)
- `--database-url` / `OXI_AUTH_DATABASE_URL` (plus `OXI_AUTH_IDENTITY_DATABASE_URL` or `--shared-login`)
- `--keyring-file` / `OXI_AUTH_KEYRING_FILE`, `--pseudonym-salt-file` / `OXI_AUTH_PSEUDONYM_SALT_FILE`, and `--breach-file` / `OXI_AUTH_BREACH_FILE`

`OperatorDoor` (`--operator-socket` / `OXI_AUTH_OPERATOR_SOCKET`) is **disabled by default** and listens only when a local Unix socket is configured. Access requires a live operator key issued via `oxi-auth-server operator-key issue`.

## Database

Use PostgreSQL 19. Give tenant and identity transactions separate logins and let the migrator own the schema. Reserve connections for both the application and the auth pools during a rolling upgrade. See the [database layer](docs/architecture.md) and [server flags](docs/operations.md).

## Signing keys

The server uses separate signing keys for access and ID tokens. Publish a new key before activating it. Follow the [rotation and rollback guide](docs/versioning.md) to keep existing sessions usable.

## Passwords of an older project

The [import guide](docs/import.md) covers imported password hashes, live session exchange and rollback. Configure the [breached password file](crates/oxi-auth-providers/src/breached/README.md) before starting the server.

## Mail

Set up a sender and templates for verification codes and security notifications. The [host example](examples/host/pedal/src/mail.rs) shows how to choose the sender for a branch.

## Run the checks

Install the [pinned Rust toolchain](rust-toolchain.toml), just, Docker and the [development tools](CONTRIBUTING.md). The test suites start temporary PostgreSQL and Valkey containers. If you are preparing a source snapshot without lockfiles, run `cargo generate-lockfile` and `cargo generate-lockfile --manifest-path examples/host/Cargo.toml` before using the locked checks.

```sh
# Run static checks, formatting, migrations lint, cargo-deny, and Clippy
just check

# Run unit and real PostgreSQL 19 / Valkey 9 integration tests
just test

# Run PostgreSQL 19 multi-tenant RLS isolation tests directly
cargo test -p oxi-auth-rls --locked

# Build the standalone server in release mode
just build
```

Run `just verifiers-live` with the [toolchains for all nine languages](docs/live-harness.md). The runner uses the source of the verifier tag pinned in Cargo.

## Security & License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Licensed exclusively under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)).
