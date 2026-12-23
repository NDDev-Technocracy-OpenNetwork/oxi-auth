# Oxi Auth (`NDDev-Technocracy-OpenNetwork/oxi-auth`)

Pure-Rust hexagonal authentication, session management, OAuth 2.1/OIDC, WebAuthn Passkeys, TOTP 2FA, place-scoped roles and permissions, agent delegations, contacts and account recovery, security letters, audit log, consent/erasure engine, and PostgreSQL 19 RLS transaction guards.

## Documentation Map

- Start with the [project map and recovery checklist](docs/project-map.md). The [published baseline](CHANGELOG.md) uses the separate [verifier](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0). Keep release and development instructions distinct.
- Security invariants (read before changing tokens, sessions, keys, or passwords): [docs/invariants.md](docs/invariants.md)
- Architecture, database layer, lock order, and neighbouring releases: [docs/architecture.md](docs/architecture.md)
- Embedding guide: [docs/connect.md](docs/connect.md) (`examples/host`)
- Operator runbook: [docs/operations.md](docs/operations.md)
- Operator door (disabled by default): [docs/operator-role.md](docs/operator-role.md)
- Telemetry events & refusal codes: [docs/events.md](docs/events.md), [docs/refusals.md](docs/refusals.md)
- Versioning & threat model: [docs/versioning.md](docs/versioning.md), [docs/threat-model.md](docs/threat-model.md)

## Commands

- `just check` — Formatting, SQL migration lints, `cargo clippy`, `rustdoc`, and `cargo deny`
- `just test` — Workspace tests against real PostgreSQL 19 and Valkey 9 containers
- `just test-host` — Embedded host example (`examples/host`) Clippy and tests
- `just test-react` — React package (`packages/oxi-auth-react`) check, build, and `bun test`
- `just build` — Release build of `oxi-auth-server`
- `just verify` — Full local CI suite

## Engineering Rules

Work in a topic branch from `main`. Link a tracking issue to a signed pull request against `main`. Run the affected tests and let [CI](.github/workflows/ci.yaml) check the full change on GitHub-hosted runners. A merged pull request updates the source only. The [release workflow](.github/workflows/release.yaml) requires a verified signed version tag and successful CI. Do not publish packages, move a tag or deploy an application as part of a documentation update.

For changes to login, session or recovery behavior, update the affected guide and negative tests together. Use only synthetic fixtures. Never paste credentials, key material, personal data, access tokens or captured messages into logs or examples.

1. **Rust 2024 & TLS:** TLS exclusively through `rustls` with `aws-lc-rs`. Zero OpenSSL, zero `native-tls`, zero `reqwest::blocking`, zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, and zero `unwrap()`, `expect()`, or `panic!()` in library or handler code.
2. **Hexagonal borders:** `oxi-auth-core` performs zero I/O.
3. **Real services in tests:** tests run against real PostgreSQL 19 and Valkey 9, never `InMemory*` stores.
4. **Credential mutations:** only an `InteractiveUser` with a live session and recent step-up.
5. **Keys:** row-checked on every call; revocations are append-only.
6. **Passwords:** admit exclusively through `PasswordGate::admit`; breach-check failure is always an error.
7. **Tokens:** verified exclusively through `oxi-auth-verify-core` / `oxi-auth-verify`; tokens carry no roles or permissions.
8. **Sessions:** single row read on every request; stateless counter-based refresh tokens with replay/theft detection.
9. **Telemetry:** zero PII or secrets; protected events belong exclusively in `audit_log`.
10. **Migrations & locks:** table registry changes always ship with a migration; locks follow the order in [docs/architecture.md](docs/architecture.md).
11. **Fail-closed startup:** `OXI_AUTH_DEPLOYMENT_REALM`, `OXI_AUTH_ISSUER`, and `OXI_AUTH_AUDIENCE` have no implicit defaults.
