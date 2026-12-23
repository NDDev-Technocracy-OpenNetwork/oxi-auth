# Live 9-Language Verifier Harness

`oxi-auth` keeps one shared live end-to-end harness in
[`apps/oxi-auth-server/tests/live_verifiers.rs`](../apps/oxi-auth-server/tests/live_verifiers.rs)
that runs a real compiled `oxi-auth-server` on ephemeral PostgreSQL 19 and Valkey 9 behind an
in-process strict TLS 1.3 `rustls` HTTPS loopback proxy.

All 9 language verifiers and their example HTTP services (`rust`, `c23`, `cpp23`, `r`, `mojo`,
`dart`, `go`, `python`, `typescript`) live in
[`NDDev-Technocracy-OpenNetwork/oxi-auth-verify`](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify)
and plug into this single harness through the uniform 6-variable HTTP service contract below.

## 1. Unified HTTP Service Contract (All 9 Languages)

The harness contacts each example at `127.0.0.1:$PORT`. Use an isolated runner with no inbound
access to the test ports. The Rust and Go examples in the v0.4.0 source bind wildcard addresses.

### Environment variables

| Variable | Required | Meaning |
|---|---|---|
| `PORT` | yes | Loopback TCP port to bind (`127.0.0.1:$PORT`). |
| `AUTH_ISSUER` | yes | Expected JWT `iss` claim (exact match). |
| `AUTH_AUDIENCE` | yes | Expected JWT `aud` claim (exact match). |
| `AUTH_JWKS_URL` | yes | HTTPS TLS 1.3 URL of the live server access-token JWKS (for example `https://127.0.0.1:<port>/.well-known/jwks.json`). |
| `AUTH_CA_CERT` | optional | Path to a PEM root CA file to trust in addition to (or instead of) system roots when connecting over HTTPS TLS 1.3 to `AUTH_JWKS_URL` and `AUTH_ME_URL`. Always set by the live harness. |
| `AUTH_ME_URL` | optional | HTTPS TLS 1.3 URL of `GET /v1/auth/me` (for example `https://127.0.0.1:<port>/v1/auth/me`). When set, the service verifies that the session is still live after local JWT verification. Always set by the live harness. |

TLS requirements:

- The harness proxy accepts **strict TLS 1.3 only** (`rustls` + `aws-lc-rs`, ALPN `http/1.1`) with
  an ephemeral `rcgen` CA certificate written to `AUTH_CA_CERT` and a leaf certificate valid for
  `127.0.0.1` and `localhost`. The leaf includes the Authority Key Identifier required by Python's
  strict X.509 validation. TLS 1.2 handshakes are rejected.
- Every service must verify the server certificate against `AUTH_CA_CERT` (never disable TLS
  certificate verification).
- Runtime note: runtimes that read extra CA roots only at startup (such as Bun/Node via
  `NODE_EXTRA_CA_CERTS`, or standard libraries that honor `SSL_CERT_FILE`) should either load
  `AUTH_CA_CERT` explicitly in code or export the runtime variable inside `examples/<lang>/run.sh`
  before execing the service.

### HTTP endpoints

#### `GET /healthz`

- Status: `200 OK`
- Body: `ok` (trailing newline allowed)
- Optional header: `X-Operator-Instance-Id: <opaque per-process boot id>`. When emitted (as the
  built-in Rust reference service does), the harness asserts that the value stays identical across
  all four steps and across `SIGHUP` rotation, proving the live process was never restarted behind
  a wrapper.

#### `GET /protected`

Header: `Authorization: Bearer <token>` (require a single `Authorization` header with a non-empty
`Bearer ` token).

Processing steps:

1. **Local JWT verification:** Verify the Bearer token using the language's verifier against
   `AUTH_ISSUER`, `AUTH_AUDIENCE`, and `allowed_principal_kinds` including `interactive`, loading
   public keys from `AUTH_JWKS_URL` over HTTPS TLS 1.3. When a token carries an unknown `kid`, the
   verifier must automatically refresh JWKS without restarting the service (respecting the access
   token contract's background reload and `unknown_kid_refresh_cooldown_secs`).
2. **Live session check (when `AUTH_ME_URL` is set):** Send `GET $AUTH_ME_URL` over HTTPS TLS 1.3
   (trusting `AUTH_CA_CERT`) with the same `Authorization: Bearer <token>` header and redirects
   disabled. Accept only `200 OK`; treat `401` and `403` as a revoked session (`401 Unauthorized`).
3. **Success response:** `200 OK`, `Content-Type: application/json`:
   ```json
   {
     "sub": "<subject uuid>",
     "tenant_id": "<tenant uuid>",
     "place_id": "<place uuid>",
     "principal_kind": "interactive"
   }
   ```
4. **Refusal response:** On any failure (missing header, non-Bearer or empty Bearer header,
   corrupted signature, expired/foreign/ID token, unknown key, revoked session), return
   `401 Unauthorized`, `Content-Type: application/json`:
   ```json
   {
     "error": "invalid_token"
   }
   ```
   Any non-empty string value in `"error"` is accepted by the harness (for example `invalid_token`
   or `session_revoked`). Never leak internal token verification details or secrets in the body.

## 2. Four live steps and a separate TLS check

The harness starts one `oxi-auth-server` (bootstrapped on real PG 19 + Valkey 9 with active
signing key `access-1`), starts the strict TLS 1.3 loopback proxy, spawns every service under test
on its own loopback port, waits for `GET /healthz` -> `200 ok`, and runs four steps **without
restarting any service process**:

1. **Sign-in and claim verification:** Sign in via `POST /v1/auth/login` (obtaining an `access-1`
   access token and an ID token). Call `GET /protected` on each service and assert `200 OK` with
   exact `sub`, `tenant_id`, `place_id`, and `principal_kind == "interactive"`.
2. **Bad-token refusal:** Call `GET /protected` with:
   - no `Authorization` header,
   - a `Basic` header,
   - an empty `Bearer ` header,
   - the access token with a corrupted signature,
   - the OIDC ID token (`typ = "JWT"`) presented as a Bearer credential,
   - a live MFA enrollment token from an organization requiring a second factor,
   - an expired access token (`exp` in the past, signed with the server's active `access-1` key),
   - an access token with a foreign `iss` claim (signed with `access-1`),
   - an access token with a foreign `aud` claim (signed with `access-1`),
   - a well-formed access token signed by an unknown foreign Ed25519 key absent from JWKS.
   Assert `401 Unauthorized` and a JSON body with a non-empty `"error"` string on every case.
3. **Live session revocation (logout):** Call `POST /v1/auth/logout` on `oxi-auth-server` with
   the access token, confirm `GET /v1/auth/me` returns `401`, then call `GET /protected` on each
   service with the same access token and assert `401 Unauthorized` (enforced via `AUTH_ME_URL`).
4. **Hot signing key rotation (`SIGHUP`) without service restart:** Pre-stage `access-2` in
   PostgreSQL, atomically swap the server keyring file to active `access-2` with `access-1` in
   `retired_public_keys`, send `SIGHUP` to `oxi-auth-server`, wait for `/.well-known/jwks.json`
   to publish both `access-1` and `access-2`, and sign in again to obtain a fresh access token with
   `kid = "access-2"`. Poll `GET /protected` concurrently across all already-running services (up
   to 45 seconds so the contract's 30-second `unknown_kid_refresh_cooldown_secs` elapses once in
   parallel across all 9 languages) until each returns `200 OK` with the new session's `sub`,
   `tenant_id`, `place_id`, and `principal_kind == "interactive"`. Assert every service kept its
   live process without restarting (same PID, unchanged Linux `/proc/<pid>/stat` start time,
   unchanged Docker `State.Pid`/`StartedAt` with `RestartCount == 0`, and unchanged
   `X-Operator-Instance-Id` when emitted).

**Negative `AUTH_CA_CERT` TLS verification check**

Launch fresh instances against the same TLS 1.3 proxy with an unrelated CA. Present a new live
access token to `GET /protected`. Each service must return 503 or 401, or fail closed at startup
if it loads JWKS eagerly.

## 3. Running the harness

Use the reviewed source of [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify) at
`v0.4.0`. The test runs its build scripts. CI checks the tag commit and
runs all nine examples with no language filter. Missing examples or tools fail the run.

For automatic source discovery, install Git, `jq` and `realpath` and run
`just verifiers-live`. To supply the reviewed checkout explicitly, run

```bash
OXI_AUTH_FFI_DIR="$PWD/../oxi-auth-verify" OXI_AUTH_FFI_REQUIRE_ALL=1 just verifiers-live
```

The tag's source and lockfile suffice. Without a platform archive the harness builds
`oxi-auth-ffi` from source. To exercise a verified matching binary package as well,
set `OXI_AUTH_FFI_RELEASE_ARCHIVE` to its absolute path alongside
`OXI_AUTH_FFI_DIR`. The recipe requires both for a platform archive.

### Toolchains and coverage

The auth server needs its pinned Rust toolchain and Docker for PostgreSQL and Valkey.
[`scripts/prepare-live-verifiers.sh`](../scripts/prepare-live-verifiers.sh) runs once in a
temporary copy before the health checks. It builds independent examples in parallel and uses
the same executables for both CA passes. The harness starts the services concurrently and prints
the running names. Launchers use `exec` to keep the service PID visible.

| Language | Example and prerequisites for v0.4.0 |
|---|---|
| Rust | Cargo with `--locked`, package `oxi-auth-verify-rust-example` |
| C23, C++23 | Make, C23 and C++23 compilers, curl, `protected_service.c` and `.cpp` |
| R | R and Rscript (4.6.2), build tools, curl, local `bindings/r` installation, `protected_service.R` |
| Mojo | Mojo 1.3.0, curl, `mojo build` with the staged module, `protected_service.mojo` |
| Dart | Dart 3.14.5, Make, locked Pub dependencies, `bin/protected_service.dart` |
| Go | Go 1.27.5, local module replacement in `examples/go/go.mod`, `main.go` |
| Python | uv, locked `bindings/python` environment. Only the v0.4.0 example uses `UV_PYTHON=3.14` for deferred annotations in `protected_service.py`. The binding still supports Python 3.13. |
| TypeScript | Bun or Node 24+, `protected_service.ts` importing `bindings/typescript` directly |

- The recipe clears `OXI_AUTH_FFI_LANGS` so it always requires all nine languages.
  With Cargo directly, `OXI_AUTH_FFI_LANGS=rust,go,python,typescript` requests a subset.
  Unknown names fail.
- `OXI_AUTH_FFI_REQUIRE_ALL=1` requires every requested language, all nine by default.
  A missing source, an incomplete manifest or a missing toolchain fails the test. Without strict
  mode unavailable languages are listed. A failed build or an empty configured suite fails.
- Custom bundles can still provide `live-services.json` or `examples/manifest.json` with
  `{"services":[{"name":"go","cmd":["./bin/example-go"],"cwd":"."}]}`, per-language
  `examples/<lang>/run.sh` or prebuilt `bin/example-<lang>` executables. A self-contained
  source archive can also be passed through `OXI_AUTH_FFI_RELEASE_ARCHIVE` alone when
  invoking the Cargo test directly.
- `OXI_AUTH_LIVE_SERVICES` adds a JSON array of command entries or a path to that array.
  These commands never satisfy missing languages in strict mode.
