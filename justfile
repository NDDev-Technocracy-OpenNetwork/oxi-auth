set shell := ["bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

migrations := "crates/oxi-auth-pg/migrations"
bad_migrations := "crates/oxi-auth-pg/tests/bad_migrations"

# Format all Rust sources
fix:
    cargo fmt --all
    cargo fmt --manifest-path examples/host/Cargo.toml --all

# Lint SQL migrations with squawk, reject duplicate version prefixes, and forbid `SELECT *`
[private]
check-migrations:
    @for f in {{ migrations }}/*.sql; do base="${f##*/}"; if [[ ! "$base" =~ ^[0-9]+_ ]]; then echo "FAIL: migration filename must start with a numeric prefix and '_': $f" >&2; exit 1; fi; done
    @dups="$(printf '%s\n' {{ migrations }}/*.sql | sed -E 's|.*/||; s/_.*//; s/^0+([0-9])/\1/' | sort | uniq -d)"; if [ -n "$dups" ]; then echo "FAIL: duplicate migration version prefix: $dups" >&2; exit 1; fi
    @if command -v squawk >/dev/null 2>&1; then squawk {{ migrations }}/*.sql; for f in {{ bad_migrations }}/*.sql; do if squawk "$f" >/dev/null 2>&1; then echo "FAIL: squawk accepted $f" >&2; exit 1; fi; done; fi
    @if grep -rnziEo '\b(select|returning)\s+([a-z_]+\.)?\*' crates/*/src {{ migrations }} apps/*/src | tr '\0' '\n' | grep .; then echo "FAIL: list explicit columns in SQL queries" >&2; exit 1; fi

# Offline formatting, forbidden unsafe/allow/expect/OpenSSL checks, and shell syntax checks
check-hygiene: check-migrations
    cargo fmt --all -- --check
    cargo fmt --manifest-path examples/host/Cargo.toml --all -- --check
    @if grep -rnE '#!?\[\s*(allow|expect)\(' crates/ apps/; then echo "FAIL: allow/expect attributes are forbidden" >&2; exit 1; fi
    @if grep -rnE '\bunsafe\b' crates/ apps/; then echo "FAIL: forbidden unsafe keyword found" >&2; exit 1; fi
    @if grep -qE '^name = "(openssl|openssl-sys|native-tls)"' Cargo.lock; then echo "FAIL: forbidden OpenSSL or native-tls dependency found in Cargo.lock" >&2; exit 1; fi
    @for f in tests/compat/*.sh; do if [ -f "$f" ]; then bash -n "$f"; fi; done
    @echo "CHECK_HYGIENE_OK"

# Static checks (hygiene, Clippy, rustdoc, cargo-deny)
check: check-hygiene
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --lib --bins --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::todo -D clippy::unimplemented
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
    @if command -v cargo-deny >/dev/null 2>&1; then cargo deny check licenses sources bans; fi

# Run workspace tests against real PostgreSQL 19 and Valkey 9 containers
test:
    cargo test --workspace --locked

# Run one test target or filter
[positional-arguments]
test-one package test_name *args:
    cargo test -p {{ package }} --test {{ test_name }} --locked -- "$@"

# Run the embedded host example checks and tests
test-host:
    cargo clippy --manifest-path examples/host/Cargo.toml --workspace --all-targets --locked -- -D warnings
    cargo test --manifest-path examples/host/Cargo.toml --workspace --locked

# Run React package checks, build, and tests
test-react:
    cd packages/oxi-auth-react && bun install --frozen-lockfile && bun run check && bun run build && bun test

# Run live React end-to-end tests against the compiled server
live-react:
    cargo test --locked -p oxi-auth-server --test live_react -- --nocapture

# Verify live tokens against all nine external services
verifiers-live:
    bash scripts/run-live-verifiers.sh

# Build the standalone auth server in release mode
build:
    cargo build --release --locked --bin oxi-auth-server

# Neighbouring-release compatibility check (starts from the first public oxi-auth tag)
compat:
    tests/compat/run.sh

# Full local verification before opening a PR
verify: check test test-host test-react live-react compat build
