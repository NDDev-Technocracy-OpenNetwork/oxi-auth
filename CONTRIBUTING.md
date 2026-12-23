# Contributing to `oxi-auth`

Thank you for contributing to `oxi-auth`. All contributions are accepted under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Prerequisites

- Use the stable Rust release pinned in [rust-toolchain.toml](rust-toolchain.toml), including `rustfmt` and `clippy`. Keep the toolchain override unset when building from this checkout.
- Docker (integration tests run against real PostgreSQL 19 and Valkey 9 containers, never `InMemory*` stores)
- Use `just` for recipes, `cargo-deny`, `squawk`, `gitleaks` and `actionlint` for CI checks, and Bun for the React package. See the [live harness](docs/live-harness.md) for additional tools.

## Engineering Rules

Read [docs/invariants.md](docs/invariants.md) and [docs/architecture.md](docs/architecture.md) before modifying security, tokens, sessions, keys, passwords, schemas, or locks:

1. **Pure Rust 2024, TLS via `rustls` + `aws-lc-rs`:** no OpenSSL, no `native-tls`, no `reqwest::blocking`, no `unsafe`, no `#[allow(...)]` or `#[expect(...)]`, and no `unwrap()`, `expect()`, or `panic!()` in library or HTTP handler code.
2. **Hexagonal boundaries:** `oxi-auth-core` performs zero I/O.
3. **Real service tests:** PostgreSQL and Valkey tests run against real containers (`postgres:19-alpine`, `valkey/valkey:9.2.2-alpine`).
4. **Telemetry & audit:** technical logs carry zero PII or secrets; protected security events live in `audit_log`; documented event names are stable.
5. **Migrations:** schema registry changes always ship with migrations checked by `squawk` (no `SELECT *`, no duplicate numeric prefixes).

Read the [versioning policy](docs/versioning.md) and [threat model](docs/threat-model.md) when changing a public contract or security control.

## Running Checks and Tests

```sh
# Format and static checks
just check

# Full test suite against real PostgreSQL 19 and Valkey 9
just test

# Run a single crate or integration test
cargo test -p oxi-auth-core --locked
cargo test -p oxi-auth-rls --locked
cargo test -p oxi-auth-pg --locked

# License, ban, and source verification
cargo deny check licenses sources bans

# React package checks and tests
cd packages/oxi-auth-react && bun install --frozen-lockfile && bun run check && bun test
```

## Commits and Pull Requests

1. Sign all commits with SSH or GPG (`git commit -S`).
2. Use Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `ci:`, `chore:`).
3. Keep pull requests focused, include tests covering security and edge cases, and ensure `just verify` passes before requesting review.
4. By submitting a pull request, you confirm that your contribution is licensed under the Apache License 2.0 (Section 5 of [LICENSE](LICENSE)).
