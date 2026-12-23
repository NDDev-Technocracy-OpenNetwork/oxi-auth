# `oxi-auth` operator guide

This runbook covers startup, key rotation, diagnosis of degraded service and recovery of `oxi-auth-server` in production.

Related documentation
- [docs/events.md](events.md) defines the contract for all technical log event names.
- [docs/connect.md](connect.md) explains how to integrate the module into a project.
- [docs/import.md](import.md) covers importing people, passwords and sessions from an existing project, `--dry-run`, reporting and rollback.
- [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md) describes the S3 erasure journal.
- [crates/oxi-auth-providers/src/breached/README.md](../crates/oxi-auth-providers/src/breached/README.md) explains how to build and verify the breached-password file.
- [README.md](../README.md) gives an overview of the architecture and crates.

---

## 1. Starting `oxi-auth-server` and configuring its flags

The standalone server fails closed on startup. If a required secret is missing, PostgreSQL schema or permission checks fail, or a flag value is outside the allowed range, the process exits with an error and emits `server_failed`.

### Required HTTP server settings

Set `OXI_AUTH_DEPLOYMENT_REALM` for each installation and keep it unchanged after startup. Set `OXI_AUTH_ISSUER` to the token issuer and `OXI_AUTH_AUDIENCE` to the intended recipient. The server also checks the following settings.

1. **PostgreSQL 19 database.** Use `OXI_AUTH_DATABASE_URL` for the tenant role and `OXI_AUTH_IDENTITY_DATABASE_URL` for the identity role. Using a single shared login requires the explicit `--shared-login` flag. This reduces isolation in the event of SQL injection and is needed only by embedded projects that share a transaction.
2. **Key file (`OXI_AUTH_KEYRING_FILE`).** Supply a JSON file from SOPS on tmpfs with `access_jwt`, `id_jwt`, `sealing_keys` and `refresh_keys` sections.
3. **Pseudonym salt (`OXI_AUTH_PSEUDONYM_SALT_FILE`).** Supply a file containing a string of at least 16 characters. Set the salt once per environment and never change it.
4. **Breached-password file (`OXI_AUTH_BREACH_FILE`).** Use a local binary file built with `oxi-auth-server breach-file collect`. Password checks make no outbound network requests. If given a test list, the server emits the `breach_test_list` warning and `/readyz` returns `"breached_passwords": "test_list"`. Never use a test list in production.

### Complete flag and environment variable reference (`ServerConfig`)

#### Network, proxies and HTTP timeouts

| CLI flag | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--bind` | `OXI_AUTH_BIND` | `127.0.0.1:8085` | HTTP listener address and port. The default listens only on loopback. |
| `--trusted-proxies` | `OXI_AUTH_TRUSTED_PROXIES` | empty | Comma-separated list of trusted reverse proxy IPs or CIDRs allowed to forward `X-Forwarded-For`. If the list is empty behind a proxy, all clients share one attempt limit and the server warns with `trusted_proxies_empty`. |
| `--trusted-origins` | `OXI_AUTH_TRUSTED_ORIGINS` | empty | Allowed origins of the form `https://host[:port]` when the frontend and authentication server use different addresses. |
| `--trusted-networks` | `OXI_AUTH_TRUSTED_NETWORKS` | empty | Comma-separated list of trusted project network IPs or CIDRs. The server combines these with each organization's networks when checking `only_from_trusted`. |
| `--trusted-computer-idle-days` | `OXI_AUTH_TRUSTED_COMPUTER_IDLE_DAYS` | none | Idle period in days for a trusted computer (`1..=3650`). After this period the background job automatically revokes trust and records `auth.trusted_computer_revoked` with `actor = system` and `reason = idle_expired` in `audit_log`. Automatic revocation is disabled if unset. |
| `--public-base-url` | `OXI_AUTH_PUBLIC_BASE_URL` | value of `--issuer` | Public base URL used to check the BFF `htu` and determine the default site address. |
| `--header-read-timeout-secs` | `OXI_AUTH_HEADER_READ_TIMEOUT_SECS` | `10` | Maximum seconds to receive HTTP request headers (`1..=60`, to protect against Slowloris). Active request bodies and idle keep-alive connections have a separate minimum of `30` seconds. |

#### Service identity, tokens and lifetimes

| CLI flag | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--service-name` | `OXI_AUTH_SERVICE_NAME` | `oxi-auth` | Service alias in `/healthz` and telemetry (`[a-z0-9][a-z0-9._-]{0,63}`). |
| `--deployment-realm` | `OXI_AUTH_DEPLOYMENT_REALM` | none (required) | Global flag, also accepted by `rewrap-secrets`. A nonempty environment context without leading or trailing whitespace or control characters. It is included in HKDF and the AAD for encrypting secrets at rest. |
| `--residency` | `OXI_AUTH_RESIDENCY` | `gdpr` | The compliance profile can be `none`, `gdpr`, `kz-pd-strict` or `ru-fz152-strict`. Strict profiles replace free-form log text with `[REDACTED_FREE_TEXT]` and prohibit Resend and external OTLP without an explicit perimeter. |
| `--deployment-slot` | `OXI_AUTH_DEPLOYMENT_SLOT` | none | Deployment slot for telemetry. Choose `blue`, `green`, `canary`, `primary`, `worker` or `local`. |
| `--release-digest` | `OXI_AUTH_RELEASE_DIGEST` | none | Immutable release digest, for example `sha256:...`. |
| `--issuer` | `OXI_AUTH_ISSUER` | none (required) | Value of `iss` in issued JWTs. |
| `--audience` | `OXI_AUTH_AUDIENCE` | none (required) | Value of `aud` in access tokens. |
| `--access-token-cookie` | `OXI_AUTH_ACCESS_TOKEN_COOKIE` | none | Optional name of a `__Host-` cookie (`HttpOnly; SameSite=Lax; Secure; Path=/`) for browser transport of Bearer tokens. On sign-in, exchange or refresh with DPoP, the server clears this cookie, returns the access token in the response body and sets the refresh cookie. Enables a single fail-closed worst-case browser cookie budget check of `<= 4096 B`, accounting for `cookie_name`, `issuer`, `audience`, `kid`, `alg`, `amr`, `membership_ver = u64::MAX`, DPoP `cnf.jkt` and the `client_id` limit. The check runs at startup, in `doctor` and on `SIGHUP`. `EdDSA` and compact `ML-DSA-44` are allowed. An oversized `ML-DSA-44` and any `ML-DSA-65` are rejected. `ML-DSA-65` is allowed only with the `Authorization: Bearer` or `DPoP` headers. |
| `--access-ttl-secs` | `OXI_AUTH_ACCESS_TTL_SECS` | `900` | Access token lifetime in seconds. The server enforces `60..=3600` and rejects out-of-range values at startup. |
| `--refresh-idle-ttl-secs` | `OXI_AUTH_REFRESH_IDLE_TTL_SECS` | `604800` (7 days) | Session idle timeout in seconds. The server enforces `300..=31536000` and a maximum of `--refresh-absolute-ttl-secs`. The cookie lifetime is the smaller of `idle` and `absolute`. |
| `--refresh-absolute-ttl-secs` | `OXI_AUTH_REFRESH_ABSOLUTE_TTL_SECS` | `2592000` (30 days) | Absolute session lifetime in seconds, strictly `3600..=31536000`. |
| `--rp-id` | `OXI_AUTH_RP_ID` | `localhost` | WebAuthn Relying Party ID (the domain for passkeys). |
| `--rp-origin` | `OXI_AUTH_RP_ORIGIN` | value of `--public-base-url` / `--issuer` | WebAuthn Relying Party Origin URL. |

#### PostgreSQL 19 database and pool sizing

| CLI flag | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--database-url` | `OXI_AUTH_DATABASE_URL` | required | DSN for the tenant-mode login. |
| `--identity-database-url` | `OXI_AUTH_IDENTITY_DATABASE_URL` | required without `--shared-login` | DSN for the identity-mode login (sign-in, recovery, keys and erasure). |
| `--shared-login` | `OXI_AUTH_SHARED_LOGIN` | `false` | Use one login for both modes. Incompatible with `--identity-database-url`. |
| `--schema` | `OXI_AUTH_SCHEMA` | `oxi_auth` | PostgreSQL schema for this instance of the module. |
| `--tenant-role` | `OXI_AUTH_TENANT_ROLE` | none (`<schema>_tenant`) | NOLOGIN role for tenant transactions. |
| `--identity-role` | `OXI_AUTH_IDENTITY_ROLE` | none (`<schema>_identity`) | NOLOGIN role for identity transactions. |
| `--tenant-setting` | `OXI_AUTH_TENANT_SETTING` | `app.tenant_id` | PostgreSQL GUC variable holding the current `tenant_id`. |
| `--permissions-file` | `OXI_AUTH_PERMISSIONS_FILE` | none | JSON file containing the project's permission catalog. Use the same file for `migrate` and the server. |

The `migrate` subcommand accepts these additional options.

| CLI flag (`migrate`) | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--migrator-database-url` | `OXI_AUTH_MIGRATOR_DATABASE_URL` | required without `--print-roles` | DSN for the schema owner's login. Use it only with `migrate`. Never pass it to the HTTP server. |
| `--audit-keep-months` | `OXI_AUTH_AUDIT_KEEP_MONTHS` | unchanged | Retention period for `audit_log` partitions in months. Set `0` for indefinite retention. |
| `--lock-wait-secs` | none | `30` | Seconds to wait for a concurrent migration of the same schema. |
| `--print-roles` | none | `false` | Print SQL to create `NOLOGIN` roles without passwords and exit. Requires `--tenant-login`. |
| `--tenant-login` | none | none | PostgreSQL login name used by `--database-url`. Use with `--print-roles`. |
| `--identity-login` | none | none | PostgreSQL login name used by `--identity-database-url`. Use with `--print-roles` when running without `--shared-login`. |

**PostgreSQL TLS rules**
- TLS is optional for loopback (`127.0.0.1`, `::1`, `localhost`) and Unix sockets.
- Every remote PostgreSQL host requires `sslmode=verify-full` or `sslmode=verify-ca`. The `hostaddr=` parameter is forbidden because it would bypass the certificate hostname check.

**Database pool sizes in `oxi-auth-server`**
- The HTTP server calls `database.connect(20)`.
  - With separate logins, the tenant pool has `20` connections and the identity pool has `10` connections (`max_connections / 2`). Add `1` dedicated connection for the background refusal writer (`Refusals`) and `1` dedicated connection for the side identity pool (`side_identity` for independent attempt counters, OTP and Operator key liveness checks). Each server instance uses a total of `32` connections.
  - With `--shared-login`, the shared pool has `20` connections. Add `1` for the refusal writer and `1` for the side identity pool (`side_identity`), for a total of `22` connections per instance.
- Maintenance CLI commands open small pools (`2` for `revoke-key`, `account` and `check-contacts`, and `4` for `bootstrap` and `rewrap-secrets`).
- The server checks two thresholds at startup.
  - If the maximum pool size is below `10`, the server logs `database_pool_small`.
  - If the available PostgreSQL connections cannot accommodate two server instances for a blue/green deployment (`2 * (pool_max + 2) > max_connections - superuser_reserved_connections - reserved_connections`), the server logs `database_connections_short`.

#### Secrets, Valkey, passwords, email and telemetry

| CLI flag | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--keyring-file` | `OXI_AUTH_KEYRING_FILE` | required | Global flag, also accepted by `rewrap-secrets`. Path to the JSON key file on tmpfs. |
| `--providers-config-file` | `OXI_AUTH_PROVIDERS_FILE` | none | JSON configuration for OAuth providers, Telegram bots, BFF keys, the site list and email (SMTP or Resend). |
| `--sign-in-rules-file` | `OXI_AUTH_SIGN_IN_RULES_FILE` | none | JSON sign-in rules file (`SignInRules`). Specifies sign-in methods and their order, address types, the second step, the confirmation window and the trusted-place rule. |
| `--pseudonym-salt-file` | `OXI_AUTH_PSEUDONYM_SALT_FILE` | required | File containing the environment's pseudonym salt. |
| `--valkey-url` | `OXI_AUTH_VALKEY_URL` | none | Optional Valkey 9.2+ endpoint (`redis://...` or `rediss://...`). Speeds up short-term attempt counting. |
| `--valkey-prefix` | `OXI_AUTH_VALKEY_PREFIX` | `oxi_auth` | Prefix for keys in Valkey. |
| `--breach-file` | `OXI_AUTH_BREACH_FILE` | required | Local breached-password file. |
| `--password-words` | `OXI_AUTH_PASSWORD_WORDS` | empty | Project-specific words (brands and names) prohibited in new passwords. |
| `--password-min-length` | `OXI_AUTH_PASSWORD_MIN_LENGTH` | none (`15`, or `8` with 2FA) | Minimum length of a new password (`>= 8`). |
| `--imported-passwords` | `OXI_AUTH_IMPORTED_PASSWORDS` | `false` | Allow sign-in using imported password hashes from the legacy project. The server replaces them on the first successful sign-in. Disable after completing the migration. |
| `--password-max-wait-secs` | `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` | `10` | Maximum time to wait in the Argon2id queue (`1..=60`). If the queue is full, the client immediately receives `503` without consuming an attempt (`password_queue_full`). |
| `--password-parallel` | `OXI_AUTH_PASSWORD_PARALLEL` | based on CPU cores and 1/4 of RAM | Limit on concurrent Argon2id hashing operations. |
| `--time-zone` | `OXI_AUTH_TIME_ZONE` | `UTC` | Time zone for timestamps in emails, for example `UTC`. |
| `--new-device-letters` | `OXI_AUTH_NEW_DEVICE_LETTERS` | `false` | Send a security email when someone signs in from a new device. |
| `--tell-unknown-address` | `OXI_AUTH_TELL_UNKNOWN_ADDRESS` | `false` | Explicitly report an unknown address when a code is requested. This discloses whether an account exists. |
| `--addresses-by-employee-only` | `OXI_AUTH_ADDRESSES_BY_EMPLOYEE_ONLY` | `false` | Prevent users from changing their own addresses. Only an employee can change them. |
| `--phone-country` | `OXI_AUTH_PHONE_COUNTRY` | `KZ` | Two-letter country code for numbers without `+`. |
| `--otlp-grpc-endpoint` | `OXI_AUTH_OTLP_GRPC_ENDPOINT` | none | OTLP gRPC endpoint, for example `http://127.0.0.1:4317`. |
| `--telemetry-perimeter-file` | `OXI_AUTH_TELEMETRY_PERIMETER_FILE` | none (`LocalDefault`) | JSON allowlist for the `ProjectIsolated` perimeter. Required for OTLP under the `kz-pd-strict` and `ru-fz152-strict` profiles. |
| `--erasure-journal-file` | `OXI_AUTH_ERASURE_JOURNAL_FILE` | none | JSON configuration for the S3 erasure journal (`oxi-auth-journal`). Enables the background erasure worker and journal checks on `/readyz`. |
| `--erasure-base-mark` | `OXI_AUTH_ERASURE_BASE_MARK` | required with `--erasure-journal-file` | Expected UUID of `erasure_base.mark`. Startup fails closed if the journal is configured without this value. A mismatch after a database restore immediately makes `/readyz` return `503`. |
| `--erasure-people` | `OXI_AUTH_ERASURE_PEOPLE` | value of `--schema` | Name of the subject type in erasure journal entries (`SealWith::people`). |
| `--operator-socket` | `OXI_AUTH_OPERATOR_SOCKET` | none | Path to the `OperatorDoor` Unix socket for administrative access by the Operator role. |

#### Operator door (`OperatorDoor`) and socket permissions `0750` / `0660`

The ordinary HTTP port rejects Operator access. Presenting an Operator key on the public port triggers immediate rejection and the `operator_key_outside` event. Operator access uses a separate Unix socket configured through `OXI_AUTH_OPERATOR_SOCKET`.

1. **Socket directory (`0750` or `2750`)**
   - The account running the server must own the directory. The group must have no write access, and `others` must have no access at all.
   - When opening the socket, `OperatorDoor` checks the directory permission bits against `mode & 0o027 == 0`. With broader permissions such as `0755` or `0770`, the door stays closed and the server logs `operator_door_failed`. The main HTTP server continues to run.
   - Use the following command to create the directory with setgid `2750` so files inherit the operator group.
     ```sh
     install -d -m 2750 -o oxi-auth -g operator-door /run/oxi-auth-door
     ```
2. **Socket file (`0660`)**
   - After `bind()`, the server sets socket file permissions to `0660` (`rw-rw----`). Only the process owner and members of the dedicated `operator-door` group can connect.
   - When running two versions side by side in a blue/green deployment, give each replica a distinct socket filename, for example `/run/oxi-auth-door/blue.sock` and `/run/oxi-auth-door/green.sock`. Otherwise, the new replica will find the socket in use.
3. **Manage the door lifecycle**
   - The socket stays closed while the database has no valid Operator key. Issue a key with `oxi-auth-server operator-key issue --key-file /dev/shm/key` (`--days` defaults to `90` and accepts `1..=3650`). The door opens automatically within 5 seconds without a restart and emits `operator_door_open`.
   - Starting 14 days before the last key expires, the server logs `operator_key_ends_soon` once a day. For planned replacement use `oxi-auth-server operator-key replace --key <prefix> --key-file /dev/shm/key`. The defaults are `--days 90` and an overlap of `--overlap-hours 24`. Use `--overlap-hours 0` to revoke the old key immediately.
   - Connect from a workstation or operator host only through SSH socket forwarding.
     ```sh
     ssh -N -L 127.0.0.1:8471:/run/oxi-auth-door/blue.sock project-server
     ```

### Main maintenance subcommands

| Subcommand | Purpose |
| --- | --- |
| `migrate` | Apply migrations, grants, RLS and the permission catalog. Use `--print-roles --tenant-login ... --identity-login ...` to print role creation SQL without passwords. Set `--audit-keep-months N` to control retention of `audit_log` partitions (`0` keeps them indefinitely). |
| `bootstrap` | Create the first organization and its first owner. Read the password from a file (`--admin-password-file`) and check it against `OXI_AUTH_BREACH_FILE`. MFA is required by default. Use `--require-mfa false` to disable the requirement. |
| `breach-file collect \| check \| test-list` | Build and check the local breached-password database. |
| `revoke-key` | Permanently revoke a JWT signing key with `--kid`. Use `--force` in an emergency. |
| `operator-key issue \| replace \| revoke \| list` | Issue, rotate, revoke or list keys for the Operator role at the operator door (`OperatorDoor`). |
| `rewrap-secrets` | Rewrap TOTP secrets in the database under the active `sealing_key` in batches (`--batch-size`, `--max-batches`), or check how many remain (`--check`). |
| `account reset-password \| replace-contact \| confirm-recovery \| ask-for-confirmation \| allow-from-anywhere \| add-trusted-network \| reopen-second-factor` | Provide emergency assistance to a user or organization. Reset a password, replace a contact, confirm or request confirmation of recovery, remove a trusted-place restriction, add a trusted network or reopen the second factor. |
| `check-contacts` | Check email and phone lookup keys after updating normalization rules. Makes no changes. |
| `openapi` | Print the complete OpenAPI 3.1 specification to stdout as JSON without connecting to the database. |
| `doctor` | Run nondestructive preflight diagnostics. Check configuration, key file permissions (`0600`), the `OperatorDoor` directory and socket permissions (`0660` for the socket), key rings, browser cookie budget (`<= 4096 B`), sign-in rules, database and migrations, erasure coverage and decryption of sample TOTP secrets. Use `--json` for machine-readable JSON. Exit status is `0` when `ok == true` and `1` on any `fail`. |
| `owner give` | Grant the owner role to an active member of an organization with no active owner. Supply `--tenant-id` and either `--person-id` or `--identifier`. If an owner exists, use `--force`. |
| `import-people rollback` | Import people, passwords, contacts, roles and consents from a legacy project (`import-people [--dry-run] [--portion N]`), assigning a `batch_id` and producing a structured JSON report, or perform a fail-closed batch rollback (`import-people rollback --batch-id <uuid> [--dry-run] [--skip-active]`). See [docs/import.md](import.md). |
| `finish-import` | Complete the migration from the legacy project. Clear the temporary `imported_person` and `exchanged_session` tables and report how many imported password hashes remain. |
| `recover` | Replay the external S3 erasure journal after restoring PostgreSQL from a backup (`--copy-made-at`, `--new-base-mark` or `--rotate-base-mark`, `--step-lease-secs`). |
| `acknowledge-journal-damage` | Record an operator's manual acknowledgment of a single damaged erasure journal object (`--place`, `--note`). |
| `clear-recovery-stop` | Clear a persisted `TooShort` or `TwoLines` stop on an open recovery and rewind the journal cursor (`--recovery-id`, `--note`). |
| `confirm-holds` | Confirm that the `holds` for a pending erasure were checked and restored after database recovery (`--erasure-id`, `--recovery-id`). |

The `import-people` subcommand accepts these additional options.

| CLI flag (`import-people`) | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--dry-run` | none | `false` | Perform a dry run without writing anything to the database (also accepts the alias `--check`). Check the incoming JSONL stream, contact and UUID conflicts, existing imports and password policies. Print a structured JSON report. |
| `--portion` | none | `200` | Number of people to write in one transaction (`1..=2000`). Changes to an organization's rights wait while a portion containing rights changes is written. |

The `import-people rollback` subcommand accepts these additional options.

| CLI flag (`import-people rollback`) | Environment variable | Default | Purpose and constraints |
| --- | --- | --- | --- |
| `--batch-id` | none | required | UUID of the batch (`batch_id`) returned by `import-people`. |
| `--dry-run` | none | `false` | Show which batch records are eligible for rollback and which will appear in `skipped_active`. Write nothing to the database. |
| `--skip-active` | none | `false` | Leave people who have signed in or changed untouched. Roll back only untouched records. Without this flag, the presence of active users aborts rollback without writing any changes. |

### Shutdown sequence (`SIGTERM` / `SIGINT`)

On `SIGTERM` or `SIGINT`, the server logs `server_stopping`, stops accepting new HTTP connections and gives the mail courier up to `15` seconds (`LETTERS_LAST_CALL`) to finish its current delivery of security emails. It stops background key synchronization (`follow_keys`) and the database worker (`run_in_background`), closes the database pools and flushes the telemetry buffer. In systemd or Kubernetes, set `TimeoutStopSec` or `terminationGracePeriodSeconds` to at least `30` seconds.

---

## 2. Rotate keys without downtime

The key file (`OXI_AUTH_KEYRING_FILE`) contains four independent key sets. Validation is strict (`deny_unknown_fields`). Errors identify the path and line but never print secret values.

```json
{
  "access_jwt": {
    "active_kid": "access-2026-12",
    "active_seed_hex": "<64 hex>",
    "staged_public_keys": [
      { "kid": "access-2027-01", "alg": "ML-DSA-44", "public_x_hex": "<2624 hex>" }
    ],
    "retired_public_keys": []
  },
  "id_jwt": {
    "active_kid": "id-2026-12",
    "active_seed_hex": "<64 hex>",
    "staged_public_keys": [],
    "retired_public_keys": []
  },
  "sealing_keys": {
    "active_key_id": "seal-v2",
    "active_key_hex": "<64 hex>",
    "overlap_keys": [{ "key_id": "seal-v1", "key_hex": "<64 hex>" }]
  },
  "refresh_keys": {
    "active_key_id": "refresh-v2",
    "active_key_hex": "<64 hex>",
    "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "<64 hex>" }]
  }
}
```

The `"alg"` field is optional in `access_jwt`, `id_jwt` and entries in `staged_public_keys`/`retired_public_keys`. It defaults to `"EdDSA"`. Serialization and generation of `EdDSA` keys omit `"alg"`. For `"ML-DSA-44"` and `"ML-DSA-65"`, the server writes `"alg"` explicitly. Supported values are `"EdDSA"` (32-byte seed / 64 hex digits, 32-byte public key / 64 hex digits, RFC 8037 `kty: "OKP"`), `"ML-DSA-44"` (32-byte seed / 64 hex digits, 1312-byte public key / 2624 hex digits, RFC 9964 `kty: "AKP"`) and `"ML-DSA-65"` (32-byte seed / 64 hex digits, 1952-byte public key / 3904 hex digits, RFC 9964 `kty: "AKP"`).

**Two-step upgrade rule for moving to ML-DSA**
1. First upgrade **all** `oxi-auth-server` replicas and the `oxi-auth-verify` verifiers (to `0.4.0+`) to versions that support ML-DSA (`RFC 9964 AKP`). Keep the key file on `EdDSA` only, without the `"alg"` field.
2. Only after all replicas and verifiers have been upgraded, add `ML-DSA-44` or `ML-DSA-65` keys to the key file and database (`signing_keys`). **Important.** Once an ML-DSA key is active, rolling back to an EdDSA-only version requires first removing the ML-DSA key from the active ring by rotating back to `EdDSA` without `"alg"`, then clearing the ML-DSA rows from `signing_keys`.

The `access_jwt` and `id_jwt` keys have separate JWKS endpoints (`/.well-known/jwks.json` and `/.well-known/id-token-jwks.json`). Both can publish keys for different algorithms (`OKP` and `AKP`) simultaneously for a smooth transition between algorithms. They must never share a `kid`. With `--access-token-cookie` (`OXI_AUTH_ACCESS_TOKEN_COOKIE`) enabled, the same worst-case browser cookie formula is checked at startup, in `doctor` and on `SIGHUP`. The limit is `<= 4096 B`, accounting for `cookie_name`, `issuer`, `audience`, the length of `kid`, the algorithm, `amr`, `membership_ver = u64::MAX`, DPoP `cnf.jkt` and the validated `client_id` limit. The check fails closed for `ML-DSA-65` and oversized `ML-DSA-44` configurations. `ML-DSA-65` remains fully supported with the `Authorization: Bearer` and `DPoP` headers. When the server reads a request, the `Authorization` header takes strict precedence over the cookie, with no silent fallback. A cookie carrying a DPoP-bound token (`cnf.jkt`) is always rejected with `401 invalid_dpop_proof` because cookies support only Bearer transport. On `SIGHUP`, any file error rejects the entire file (`key_file_*`). The server continues to use the previous keys in memory.

### 2.1. Scheduled JWT signing key rotation (`EdDSA`, `ML-DSA-44`, `ML-DSA-65`)

The following timing constants are defined in `crates/oxi-auth-core/src/keys.rs`.
- The JWKS cache lifetime (`JWKS_MAX_AGE_SECS`) is `300` seconds (5 minutes).
- The interval for synchronizing metadata with PostgreSQL (`KEY_SYNC_INTERVAL_SECS`) is `5` seconds.
- The delay before signing with a new key (`SIGNING_START_DELAY_SECS`) is `310` seconds (`300 + 2 * 5`).
- A lagging replica can sign with the old (`retired`) key for a window of `RETIRED_SIGNING_SECS`, set to `86400` seconds (24 hours).
- The public part of a `retired` key stays in JWKS for `RETIRED_KEY_RETENTION_SECS`, set to `90300` seconds (25 hours 5 minutes, `86400 + 3600 + 300`).

**Zero-downtime rotation, including transitions between `EdDSA`, `ML-DSA-44` and `ML-DSA-65`**

1. **Generate a new key pair (`EdDSA`, `ML-DSA-44` or `ML-DSA-65`) for `N+1` with a new unique `kid`.** Never reuse a previous `kid`. If the public key differs, the database rejects it with `key_rotation_mismatch` / `key_file_key_refused`.
2. **Prepublish the public key (`staged_public_keys`).** Add `{ "kid": "<N+1>", "alg": "<alg>", "public_x_hex": "<64|2624|3904 hex>" }` to the appropriate domain (`access_jwt` or `id_jwt`) in the SOPS file. For `EdDSA` you may omit `"alg"`. Render the file again on tmpfs on **every** replica and send `SIGHUP`.
   ```sh
   kill -HUP <pid>
   ```
   Check every replica's log for `key_file_reloaded` and look for the new `kid` at `/.well-known/jwks.json` or `/.well-known/id-token-jwks.json`.
3. **Allow at least 310 seconds (5 minutes 10 seconds) for warm-up.** During this period all verifier caches (`oxi-auth-verify` 0.4.0+ supporting RFC 9964 `AKP`) refresh and start trusting `N+1`. If you switch the active key sooner, the server keeps signing with the old key (event `next_key_waits`) and switches automatically once the 310 seconds have elapsed.
4. **Make `N+1` active.** Set `alg = "<alg>"`, `active_kid = "<N+1>"` and `active_seed_hex = "<seed N+1>"`. Remove the new key from `staged_public_keys` and keep the old public key with its `"alg"` in `retired_public_keys`. Render the file again on all replicas and send `SIGHUP`.
5. **Verify the transition.**
   - Check that the log contains none of `signing_with_retired_key`, `signing_key_rejected` or `no_signing_key`.
   - Confirm that `/readyz` returns `200 OK` and that both `active_ed25519_signer` and `id_token_ed25519_signer` are `"ok"`.
   - A replica missing the new file logs `signing_with_retired_key` every 10 minutes and stops signing after 24 hours. Deliver the file and send that replica `SIGHUP`.

### 2.2. Emergency revocation of a compromised key (`revoke-key`)

1. **If `N+1` has already been prepublished and at least 310 seconds have elapsed**
   - Switch the replicas to `N+1` using `SIGHUP` and then revoke the compromised key.
     ```sh
     oxi-auth-server revoke-key --kid <compromised_kid>
     ```
   - The command prints JSON with `"revoked": true` and `revoked_at`. All running replicas see the revocation within 5 seconds (`KEY_SYNC_INTERVAL_SECS`) and immediately remove the key from JWKS and stop using it for signing.
2. **If a compromised active key requires immediate shutdown of signing and no replacement is ready**
   - Without `--force`, the command refuses to revoke the only active key to prevent accidental downtime.
   - Run the following command to revoke it immediately.
     ```sh
     oxi-auth-server revoke-key --kid <compromised_kid> --force
     ```
   - **Warning.** Signing is unavailable until the new key is loaded and its 310-second warm-up completes (`no_signing_key`, `/readyz` returns `503`). Immediately put the new key in `OXI_AUTH_KEYRING_FILE`, send `SIGHUP` to every replica and wait for `/readyz` to change from `waiting: ... s` to `200 OK`.
3. A revoked key can never return to service.

### 2.3. Rotate `sealing_keys` and run `rewrap-secrets` without downtime

`sealing_keys` protect TOTP secrets in the database (`totp_active` and `totp_pending`, including expired pending records awaiting cleanup). At startup and on `SIGHUP`, the server checks database counts, prohibits changes to the bytes of an already loaded `key_id` and runs a decryption self-test on a sample for each `key_id` in use in the database. A mismatch or premature key removal causes rejection of the file (`key_file_key_refused`).

**Rotation procedure**

1. **Set the new key in `active_key_id` and keep the old key in `overlap_keys`.**
   - In the SOPS file, set `sealing_keys.active_key_id = "seal-v2"` and `active_key_hex = "<new>"`. In `overlap_keys`, add `{ "key_id": "seal-v1", "key_hex": "<old>" }`.
2. **Deploy the file to all replicas and send `SIGHUP` to each one.**
   - Check for `key_file_reloaded` on every instance. New and updated TOTP secrets immediately start using `seal-v2` for encryption. Existing secrets remain decryptable through `overlap_keys`.
3. **Run the database rewrap in batches (`rewrap-secrets`) using the same `--deployment-realm` (`OXI_AUTH_DEPLOYMENT_REALM`) as the server.**
   ```sh
   oxi-auth-server \
     --database-url "$OXI_AUTH_DATABASE_URL" \
     --identity-database-url "$OXI_AUTH_IDENTITY_DATABASE_URL" \
     rewrap-secrets \
     --deployment-realm "$OXI_AUTH_DEPLOYMENT_REALM" \
     --keyring-file /run/secrets/keys.json \
     --batch-size 500
   ```
   - For large databases, use `--max-batches <N>` to bound each run and repeat it. On `SIGINT` or `SIGTERM`, the command stops safely after the current batch and prints a JSON report (`rewrapped_active`, `rewrapped_pending`, `expired_pending_removed`, `remaining_by_key`, `other_keys_remaining`, `missing_keys`).
4. **Check that no records still use the old key (`--check`).**
   ```sh
   oxi-auth-server \
     --database-url "$OXI_AUTH_DATABASE_URL" \
     --identity-database-url "$OXI_AUTH_IDENTITY_DATABASE_URL" \
     rewrap-secrets \
     --deployment-realm "$OXI_AUTH_DEPLOYMENT_REALM" \
     --keyring-file /run/secrets/keys.json \
     --check
   ```
   - Confirm exit status `0` with `"other_keys_remaining": 0`, `"missing_keys": {}` and `"unreadable_keys": {}`. If any records remain under the old key, including expired `totp_pending` records, a replica has not yet received `SIGHUP` with the new file or cleanup is incomplete. Update the file and repeat step 3.
5. **Remove the old key from `overlap_keys`** and send `SIGHUP` to all replicas again.

### 2.4. Rotate `refresh_keys` without downtime

The server derives refresh tokens from the `session` row and a key in `refresh_keys`. It never stores the tokens in the database.

1. Add the new key to `refresh_keys.overlap_keys` on **all** replicas and send `SIGHUP` so that any replica can verify a token issued by a peer.
2. Switch `refresh_keys.active_key_id` to the new key, move the old key into `overlap_keys` on all replicas and send `SIGHUP`.
3. Keep the old key in `overlap_keys` for at least `--refresh-absolute-ttl-secs` (30 days by default), then remove it and send `SIGHUP`. Earlier removal forces holders of old refresh tokens to sign out and logs `refresh_key_unknown`.

---

## 3. Degraded operation and recovery for Valkey, PostgreSQL and backups with `S3Journal`

### 3.1. `/healthz` versus `/readyz`

Both routes are mounted only in the standalone server (`build_router`).

| Probe | HTTP status | What it checks | How to use it |
| --- | --- | --- | --- |
| `GET /healthz` | Always `200 OK` | Checks only that the process's HTTP loop is alive (`status: "ok"`, `service`, `timestamp`). Does not contact PostgreSQL or Valkey. | Use as a liveness probe to restart a hung container. Do not use it for traffic balancing. |
| `GET /readyz` | `200 OK` (`ready`) or `503` (`not_ready`) | `postgres_identity_rls`, `postgres_session_authority`, `active_ed25519_signer`, `id_token_ed25519_signer`, `breached_passwords` (`ok` / `test_list`). | Use for load balancer readiness and as a blue/green deployment gate. |

### 3.2. Valkey degradation and recovery

Valkey (9.2 or newer) is an **optional accelerator** for short-term attempt counts. Only PostgreSQL holds long-term lockouts (consecutive incorrect passwords and 2FA codes) and all persistent state.

- **What happens when Valkey fails**
  - If Valkey is unavailable at startup or fails during operation, the server logs `valkey_counting_failed` once and moves the counters to PostgreSQL (`attempt_counts`) for `15` minutes (`STAY_ON_FALLBACK = 900` seconds).
  - `/readyz` keeps returning `200 OK`. The service continues without downtime.
  - The 15-minute fallback is intentional. It prevents intermittent Valkey outages from repeatedly resetting short counter windows.
- **Startup exception.** If the connected Valkey version is older than `9.2` and lacks the `INCREX` command, the server refuses to start. The server classifies this as a configuration error.
- **On-call procedure**
  1. Check the Valkey node's availability, networking, TLS certificate and the credentials in `OXI_AUTH_VALKEY_URL`.
  2. Monitor PostgreSQL load (`attempt_counts`) and autovacuum while Valkey is down.
  3. After Valkey recovers, leave `oxi-auth-server` running. The server automatically switches back to Valkey at the end of the 15-minute window.

### 3.3. PostgreSQL degradation and recovery

PostgreSQL is the sole source of truth for users, sessions, permissions, keys and the audit log.

- **Failure symptoms.** `/readyz` returns `503` with `postgres_identity_rls: "unavailable"` and `postgres_session_authority: "unavailable"`. The logs show `postgres_unavailable`, `store_unavailable`, `signing_keys_unreadable`, `security_letters_stuck` and `audit_refusals_dropped`.
- **On-call procedure**
  1. Remove the unavailable replica from the load balancer if `/readyz` has not already done so automatically.
  2. Check PostgreSQL port and TLS connectivity, free disk space, the `max_connections` limit, long-running transactions and locks in `pg_stat_activity`, especially when `busy` and `audit_rotation_failed` appear.
  3. After PostgreSQL recovers, perform the following checks.
     - Verify that `GET /readyz` returns `200 OK` again.
     - Check for rows stuck in `audit_log_rest`. If `audit_month_missing` appears, check the background partition rotation task `audit_rotate()`.
     - If `audit_write_failed` or `audit_refusals_dropped` occurred, record the exact time window of the potential gap in `audit_log` in the incident report.
  4. Distinguish a simple restart from a **restore from backup**. A `refresh_counter_behind` event can indicate a restore. If the database was restored, immediately follow section 3.4. **Keep user traffic off** until you have verified erasures and reissued keys.

### 3.4. Using `S3Journal` (`oxi-auth-journal`) when restoring a PostgreSQL backup

Restoring PostgreSQL from an older backup can bring back records of people whose data was erased after the backup was taken. The external erasure journal (`oxi-auth-journal`, linked as a crate by the host project) keeps a signed chain of entries in S3-compatible storage (RustFS 1.0.5+ with versioning and Object Lock `COMPLIANCE`) on **a different machine**, separate from the database. See [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md).

**Operating and recovery rules**

1. **Separate access rights and monitor `erasure_journal_weak`.**
   - The application uses a server key without `s3:DeleteObjectVersion`, `s3:GetObjectRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:PutBucketVersioning` or `s3:BypassGovernanceRetention` permissions.
   - Only the `Cleaner` utility uses the separate cleanup key. Never give it to the HTTP server.
   - At startup, `S3Journal` checks its key restrictions and verifies that Object Lock `COMPLIANCE` is enabled. It reports any excess privileges through `erasure_journal_weak`.
2. **Rotate journal HMAC keys.**
   - Store journal signing keys by name. Each must contain at least 32 random bytes. The new key becomes `current`. Keep older keys in the configuration for as long as the journal contains entries they signed.
3. **Disable cleanup (`Cleaner`) during recovery reads.**
   - Stop all `Cleaner` jobs before reading the journal from the restored database. Deleting old entries during sequential reading makes the chain appear damaged to the reader (`Unreadable`).
4. **Recover the database from a backup.**
   - Keep the application closed to user traffic until you finish replaying erasures.
   - Read the journal through `S3Journal`. Verify signatures, `chain/<20 digits>` links, `lines/<erasure-id>` digests and the `anchor/<20 digits>` anchor. A database backup older than the last cleanup anchor cannot be verified against the journal and must be rejected.
   - If the reader returns `Unreadable` and emits `erasure_journal_damaged`, inspect the specified object (`place`) and its original version in the S3 bucket with Object Lock `COMPLIANCE`. Investigate the incident. Never skip a damaged object automatically.
   - After replaying all erasures, issue new signing keys (`access_jwt` / `id_jwt`) and `refresh_keys` to invalidate sessions and tokens created after the backup or belonging to erased people. Only then reopen traffic.

**Retention of internal identifiers after erasure (`Treatment::KeepNumber`)**

When erasure finishes, the module's steps have removed or cleared all credentials, contacts, consents, sessions and profile fields (`display_name`, `locale`, `reason` and similar fields). The tables `audit_log`, `event_outbox`, `role_assignment`, `delegation`, `delegation_subject`, `delegation_end`, `subject_receipt`, `access_key`, `access_key_end`, `person_merge`, `erasure_request`, `erasure_book`, `erasure_step_run` and `erasure_person` follow `Treatment::KeepNumber`. Their rows remain and retain only a random internal UUID without personal data, along with technical status and timestamps. This preserves audit log integrity, the history of key and delegation revocations, merge ordering (`person_merge`) and idempotent erasure replay after database recovery (`erasure_*`). Scheduled cleanup further limits retention of these technical records. The server drops `audit_log` partitions under the `--audit-keep-months` policy (`OXI_AUTH_AUDIT_KEEP_MONTHS`) and removes delivered `event_outbox` entries after 7 days. A host project embedding the module must register its own `ErasureStep` implementations for all domain tables containing personal data. Its deletion policy must explicitly cover retention of de-identified technical UUIDs (`Treatment::KeepNumber`) and the chosen retention period for `audit_log`.

---

## 4. On-call response to every `error` and `warn` event in `docs/events.md`

[docs/events.md](events.md) lists all technical log events. The `gdpr`, `kz-pd-strict` and `ru-fz152-strict` profiles hide message text (`[REDACTED_FREE_TEXT]`). Always configure alerts and searches by the stable `name` and correlate events using `trace_id`, `route_template`, `error_category` and `status_class`.

User mistakes such as an incorrect password or expired code do not appear here at `error` or `warn` level. PostgreSQL records them in `audit_log`. The technical log shows only `status_class: "4xx"`.

### 4.1. Server lifecycle

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `server_failed` | `error` | Critical (alert) | Read the `oxi-auth-server fatal error:` line in stderr or the container log. Common causes include a missing required secret or file, failed database role or migration checks (`oxi-auth-server migrate`), an invalid startup flag or a port already in use. |
| `breach_test_list` | `warn` | High in production (alert) | The server is using a test breach list, which leaves passwords unprotected against known leaks. Build a real file with `breach-file collect`, set `OXI_AUTH_BREACH_FILE` and restart the replicas. |
| `secret_file_permissions_wide` | `warn` | High (alert) | Other users can read or execute the file (`mode & 0o007 != 0`). Restrict permissions to `0600` or `0400`. For a service group, `0640` and `0440` are acceptable. The server rejects the file if the group or other users have write access. |
| `mail_not_configured` | `warn` | Medium | The `OXI_AUTH_PROVIDERS_FILE` file lacks a `mail` section. OTP codes, invitations and security emails are not sent. Configure SMTP or Resend if the project needs email. Only local SMTP is allowed under `kz-pd-strict`/`ru-fz152-strict`. |
| `trusted_proxies_empty` | `warn` | Medium | `OXI_AUTH_TRUSTED_PROXIES` is unset. Behind a reverse proxy or ingress, all clients share one IP and one attempt limit. Configure the proxy CIDR and restart. |
| `client_address_missing` | `warn` | High | This occurs only when embedding the router in a service without `into_make_service_with_connect_info::<SocketAddr>()`. All users share one attempt counter. Fix the Axum server startup code in the host project. |

### 4.2. Key file (`SIGHUP`)

All events below indicate a key file reload failure. The previous keys **remain in memory** and traffic continues uninterrupted, but the rotation did not take effect.

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `key_file_unreadable` | `error` | High (alert) | Check that `OXI_AUTH_KEYRING_FILE` exists, tmpfs is mounted, the owner and read permissions (usually `0400`/`0440`) are correct, and SOPS has finished rendering the file. Fix the problem and send `SIGHUP` again. |
| `key_file_syntax_error` | `error` | High (alert) | Invalid JSON syntax or a duplicate field, often caused by a non-atomic write. Always write to a temporary file on the same tmpfs and replace the file with an atomic `rename`. Check the JSON and repeat `SIGHUP`. |
| `key_file_unknown_field` | `error` | High | The file contains a field this server version does not recognize, such as the obsolete `paseto_v4_public` field or a misspelled name. Remove the extra field and repeat `SIGHUP`. |
| `key_file_missing_field` | `error` | High | A required section or field is missing (`access_jwt`, `id_jwt`, `sealing_keys`, `refresh_keys`). Restore the complete structure and repeat `SIGHUP`. |
| `key_file_wrong_value` | `error` | High | Check for an invalid `kid` format, unsupported `alg`, incorrect hex key length or format (64 hex digits for the seed, `public_x_hex` requires 64 hex digits for `EdDSA`, 2624 for `ML-DSA-44` and 3904 for `ML-DSA-65`), or an attempt to activate `ML-DSA-65` for `access_jwt` with `--access-token-cookie` enabled. Correct the value at the line number in the message and repeat `SIGHUP`. |
| `key_file_key_refused` | `error` | High (alert) | Possible causes are (1) reuse of a revoked or archived `kid`, (2) a different public key under an existing `kid` or changed `key_hex` bytes under a loaded `key_id` in `sealing_keys`/`refresh_keys`, (3) failed decryption self-test for stored TOTP secrets, or (4) removal from `sealing_keys` of a key still used for database rows in `totp_active`/`totp_pending`. For 1 and 2, generate a new key with a new `kid`/`key_id`. For 3, check `key_hex`. For 4, put the key back in `overlap_keys`, run `rewrap-secrets` until `--check` is clean and only then remove the key. |

### 4.3. Ed25519 signing keys

These events recur in the log every 10 minutes while the condition persists. The server logs `signing_keys_in_order` when the problem clears.

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `no_signing_key` | `error` | Critical (alert P1) | No key is authorized to sign. `/readyz` returns `503` and all sign-ins and token refreshes fail. Immediately deploy a new key in `OXI_AUTH_KEYRING_FILE` to every replica, send `SIGHUP` and wait for warm-up (310 seconds). |
| `signing_key_rejected` | `error` | High (alert) | The key in the file conflicts with metadata in the PostgreSQL `signing_keys` table, for example a public key mismatch for a `kid`. Generate a new key with a new `kid`, deploy it and send `SIGHUP`. |
| `signing_keys_unreadable` | `error` | Critical (alert) | Background synchronization (every 5 seconds) failed to read `signing_keys` from PostgreSQL. The replica is using the old cache and **will not learn of key revocations**. Restore PostgreSQL and check connectivity. |
| `new_key_waits` | `warn` | Medium | The new key is published in JWKS, but the `SIGNING_START_DELAY_SECS` window (310 seconds) has not elapsed and no previous active key is available. `/readyz` continues to return `503` and shows the remaining seconds. Wait for the timer to expire. |
| `signing_with_retired_key` | `warn` | High | This replica did not receive the new key file after rotation on its peers and is signing with a `retired` key. Signing will stop in at most 24 hours. Deliver the current `OXI_AUTH_KEYRING_FILE` and send `SIGHUP`. |

### 4.4. HTTP request processing errors

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `store_unavailable` | `error` | Critical (alert) | PostgreSQL did not respond or a required email could not be sent. Check for nearby `postgres_unavailable` or `mail_*` events with the same `trace_id` and restore the affected dependency. |
| `background_jobs_dropped` | `error` | High (alert) | The post-response background queue (lookup by project-specific name via `PersonFinder` and background email delivery) is full or jobs exceeded 30 seconds. Check for repeated number guessing at `POST /v1/auth/own/{way}/start`, slow project database queries and mail server problems. |
| `person_finder_failed` | `error` | High (alert) | The host project's `PersonFinder` port returned an error or failed to respond within 5 seconds (`error_category` is `upstream` or `timeout`). Check the host project's database or card/ticket lookup service and network connectivity. |
| `busy` | `error` | Medium (alert on a series of events) | A concurrent rights change for the same organization timed out waiting for the queue lock. Nothing was written and the client retry succeeds. No action is needed for isolated events. For a series of events, look for a long-running transaction in `pg_stat_activity`. |
| `oauth_upstream_error` | `error` | Medium (alert on a series of events) | An external sign-in provider (Google, Apple, GitHub, Telegram or OIDC) did not respond or returned an error. Check provider availability, outbound TLS and the expiry dates of its secrets and certificates. |
| `merge_rule_failed` | `error` | High (alert) | The host project's record merge policy (`MergePolicy`) could not return a decision. The merge was refused (`503`). Check the project's `MergePolicy` service or handler and network connectivity. |
| `password_hash_failed` | `error` | Critical (alert) | Argon2id failed while hashing a password. Check available container RAM, out-of-memory events, memory limits and `--password-parallel`. |
| `password_queue_full` | `error` | Medium (alert on recurrence) | The Argon2id queue exceeded `--password-max-wait-secs`. Clients received `503` without consuming an attempt. An isolated spike needs no action. For recurring events, add CPU capacity or replicas, or carefully increase `OXI_AUTH_PASSWORD_MAX_WAIT_SECS`, and check for brute-force attempts. |
| `password_check_unavailable` | `error` | High (alert) | Checking a new password against `OXI_AUTH_BREACH_FILE` failed. The server failed closed and did not save the password. Verify file integrity with `oxi-auth-server breach-file check --file ...` and check permissions, disk and mount status. |
| `serialization_error` | `error` | High (alert) | Failed to decode or encode a stored database record or response. Record `trace_id` and `route_template`, check schema and data versions and file a bug report. |
| `sealing_error` | `error` | Critical (alert) | A sealed secret (TOTP or a sealed response) could not be decrypted. Verify that **all** replicas have identical `sealing_keys` (including `overlap_keys`) and `OXI_AUTH_DEPLOYMENT_REALM`. |
| `invalid_config` | `error` | High (alert) | A setting for the requested route is missing or invalid (`route_template`, 4xx). Review provider, site, mail and permission configuration and correct the setting. |
| `invalid_totp_config` | `error` | High | TOTP configuration error. Correct the TOTP parameters and check the route again. |
| `key_rotation_mismatch` | `error` | High (alert) | The key file conflicts with `signing_keys` in PostgreSQL. Compare the `kid` and public keys. Issue a new key with a new `kid`. |
| `request_failed` | `error` | High (alert) | Unexpected internal request processing error. Record `trace_id`, `route_template` and `status_class` and file a bug report. |

### 4.5. Token verifier, sign-in passwords and cross-site requests

In a service using `oxi-auth-verify`, the `access_keys_not_loaded` event at `warn` level requires an immediate check of DNS, TLS and access to `/.well-known/jwks.json`. One hour after the last successful key download, the service starts returning `503 keys_unavailable`.

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `imported_passwords_off` | `error` | Medium | A user with a legacy imported hash was refused sign-in because `OXI_AUTH_IMPORTED_PASSWORDS` is disabled. Set `OXI_AUTH_IMPORTED_PASSWORDS=true` for the duration of the migration or offer password recovery. |
| `password_hash_not_replaced` | `warn` | Medium | The server could not replace the legacy imported hash with Argon2id after successful sign-in. The user signed in and the server will retry replacement at the next attempt. Check PostgreSQL availability and locks. |
| `password_advice_unavailable` | `warn` | Medium | The server could not check the password against the breach file during sign-in. Sign-in succeeded but no password change advice was issued. Check `OXI_AUTH_BREACH_FILE` and the disk. |
| `origin_differs_from_host` | `warn` | Medium | A state-changing request was rejected because `Origin` and `Host` refer to different sites. If legitimate users report this, check that the reverse proxy preserves `Host` and the site is listed in `OXI_AUTH_TRUSTED_ORIGINS` / `sites`. |

(The server logs `cross_site_request` at `info` level. Isolated events are normal. A spike may indicate an attempted CSRF attack.)

### 4.6. Security events

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `session_theft_detected` | `warn` | High (alert) | An old refresh token was presented outside the retry window or a BFF token arrived with a different signature. The entire session was closed. A malfunctioning mobile client can cause an isolated event. A series indicates token theft. Check the tenant's `audit_log` for `refresh_token_reused`. |
| `second_factor_locked` | `warn` | High (alert) | After a correct password, 100 consecutive incorrect 2FA codes blocked sign-in from unknown devices until the user confirms by email code. The server sent the user an email. Repeated events indicate a targeted attack using stolen passwords. |
| `password_locked` | `warn` | Medium (alert on a spike) | After 100 consecutive incorrect passwords, unknown devices are blocked, trusted devices continue to work and the server sends the user an email. Widespread events indicate credential stuffing. Check `trusted_proxies` and traffic at the perimeter. |
| `operator_key_outside` | `error` | Critical (alert P1) | An Operator key was presented on the ordinary network port instead of `OperatorDoor` and rejected. The key may have leaked or been included in an ordinary client's configuration. Revoke it immediately with `oxi-auth-server operator-key revoke --key ...` and investigate the leak. |
| `operator_door_failed` | `error` | High (alert) | A valid Operator key exists, but the `OperatorDoor` socket did not open. The rest of the service is running. Check directory permissions (`0750`/`2750`), owner, group and whether another replica uses the same socket name. |
| `operator_door_shut_by_term` | `error` | High (alert) | The last Operator key expired and the operator door closed. Issue a new key on the server with `oxi-auth-server operator-key issue --key-file /dev/shm/key`. The door will open within 5 seconds. |
| `operator_key_ends_soon` | `warn` | Medium (ticket) | The last Operator key expires within 14 days. This event recurs daily. Rotate the key as scheduled with `oxi-auth-server operator-key replace --key <prefix> --key-file /dev/shm/key`. |

### 4.7. Email and security notifications

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `security_letters_stuck` | `error` | Critical (alert) | The courier cannot read the `security_letter` queue from PostgreSQL. It retries every 30 seconds. Restore PostgreSQL connectivity. |
| `leaving_entrance_finish_failed` | `warn` | Medium | A deferred contact or external account removal could not be completed for one person. The batch continued processing the other records. Check PostgreSQL logs and locks. The next pass will retry automatically. |
| `security_letter_expired` | `warn` | High (alert) | Security emails could not be delivered within 24 hours and were deleted. Without a `mail` section, the event occurs daily. Check earlier `mail_*` events or configure the `mail` section. |
| `mail_server_unreachable` | `warn` | High (alert) | The TCP connection to SMTP or Resend could not be established or was interrupted. Check the mail server, DNS and network rules. |
| `mail_server_timeout` | `warn` | High | The mail server timed out. The message may already have been sent. Check SMTP or Resend latency and increase `timeout_secs` in the mail configuration if necessary. |
| `mail_deferred` | `warn` | Medium | The mail server temporarily refused delivery (`4xx` or a rate limit). Wait for the automatic retry. If the problem persists, check quotas and limits on the mail gateway. |
| `mail_encryption_failed` | `warn` | High (alert) | TLS negotiation or certificate validation failed. Check `host`, `encryption` and `trusted_ca_file` in the `mail` section and the SMTP certificate expiration date. |
| `mail_credentials_refused` | `warn` | High (alert) | The mail server rejected the username and password or API key. Update the credentials in `OXI_AUTH_PROVIDERS_FILE`. |
| `mail_sender_refused` | `warn` | High (alert) | The server does not allow sending from the `sender` address. Authorize the sender on SMTP or Resend, or change the `sender` address in the configuration. |
| `mail_sender_missing` | `warn` | High | Neither the place nor the project has a sender address. Add `sender` to the `mail` section. |
| `mail_recipient_refused` | `warn` | Low (alert on a series of events) | The recipient address is invalid or the server rejected it. Isolated cases result from user typos. During a spike, check IP reputation and relay settings. |
| `mail_content_refused` | `warn` | High | The mail server rejected the message content due to spam filtering or policy. Check the email templates, SPF, DKIM, DMARC and domain reputation. |
| `mail_template_failed` | `warn` | High (alert) | The email template for this message type or language is missing or broken. Correct the template and deploy the update. |
| `mail_data_mismatch` | `warn` | High | Message data does not match the email type. File a bug report. |
| `mail_subject_invalid` | `warn` | High | The subject contains a line break or control character. Check the templates and service name and file a bug report. |
| `mail_duplicate` | `warn` | Informational | The provider has already accepted a message with this idempotency key. No action is required. |
| `invitation_mail_failed` | `warn` | High | The invitation email could not be delivered to the mail server. Check the associated `mail_*` event and reissue the invitation after restoring email service. |

### 4.8. Storage (PostgreSQL, Valkey, audit log and outbox)

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `postgres_unavailable` | `error` | Critical (alert P1) | `/readyz` received no response from PostgreSQL and returned `503`. Follow the PostgreSQL recovery procedure in section 3.3. |
| `valkey_counting_failed` | `error` | Medium (alert) | Valkey failed. Counters moved to PostgreSQL for 15 minutes. The service remains available. Restore Valkey as described in section 3.2. |
| `event_not_taken` | `error` | High (alert) | The project did not accept an event from `event_outbox`. Subsequent events wait in the queue and the retry delay increases to 5 minutes. Fix the host project's event handler and verify that the queue is draining. |
| `audit_refusals_dropped` | `error` | High (alert) | Some refusals did not reach `audit_log` because of a database failure or refusal buffer overflow. The server reports this at most once every 10 seconds and in a shutdown summary. Restore PostgreSQL, check load and record the time window of the gap. |
| `audit_rotation_failed` | `error` | High | Failed to prepare future monthly `audit_log` partitions. The server retries in one hour and maintains a 3-month reserve. If this recurs, find the long transaction holding a lock on `audit_log` or `audit_log_rest`, often a backup or analytics query. |
| `audit_month_missing` | `error` | High (alert) | Records went into `audit_log_rest` because the monthly partition was never created. No data was lost. Investigate why `audit_rotate()` is not running and check the servers' system clocks (NTP). |
| `audit_write_failed` | `error` | Critical (alert) | A user action was not written to `audit_log`. Restore PostgreSQL and document the time of the potential audit log gap. |
| `database_connections_short` | `warn` | High | The startup check found that two server instances during deployment may exhaust PostgreSQL `max_connections`. Increase `max_connections`, accounting for `superuser_reserved_connections` and `reserved_connections`, or reduce the project's pool sizes. |
| `database_pool_small` | `warn` | Medium | The configured database pool has fewer than 10 connections. Requests will queue under load. Increase the pool size to at least 10 in production. |
| `refresh_key_unknown` | `warn` | High (alert) | The server received a refresh token signed by a key missing from `refresh_keys`. Verify that `refresh_keys`, including `overlap_keys`, is identical across replicas. Restore any key removed too early. |
| `refresh_counter_behind` | `warn` | Critical (if no backup was made) | The refresh token counter is newer than the value in the `session` row. The `session` table has reverted to an earlier state. This is expected just after restoring a backup. Check that `recover` completed. Otherwise, investigate an unauthorized rollback or table modification. |
| `trusted_computer_idle_sweep_failed` | `warn` | Medium | The background cleanup of idle trusted computers failed and will retry within one minute. If this recurs, check PostgreSQL availability and locks on `trusted_computer` and `audit_log`. |

### 4.9. Erasure journal (`oxi-auth-journal`)

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `erasure_journal_damaged` | `error` | Critical (alert P1) | An S3 journal object does not match its signature or chain, or it was overwritten or deleted. New erasures have stopped. Check the location (`place`) and original version in the bucket with Object Lock `COMPLIANCE` and investigate the incident (section 3.4). |
| `erasure_journal_weak` | `warn` | High (alert) | The journal is running, but its startup self-test found excess server key permissions (such as `s3:DeleteObjectVersion` or permission to change Object Lock) or disabled Object Lock `COMPLIANCE`. Restrict the server key as shown in the table in [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md) and enable Object Lock. |
| `erasure_journal_damage_acknowledged` | `warn` | High (audit) | An operator explicitly acknowledged a damaged erasure journal object with `acknowledge-journal-damage`. Keep an incident record. Any further change to that object will stop the journal again. |
| `erasure_journal_unreachable` | `warn` | High (alert) | The S3 journal is not responding. The service continues to serve users (`ready_without_journal`), but new erasures cannot start. Restore access to S3 storage and the network. |
| `erasure_sending_stalled` | `warn` / `error` | High (alert) | A sealed erasure is stuck in `sending`. The journal did not acknowledge the write or returned a receipt for another entry. The user's data has not yet been deleted. Check S3 journal availability and integrity. The server retries automatically after a transient failure. |
| `erasure_step_keeps_failing` | `error` | High (alert) | An erasure step failed 3 times in a row and is blocking completion. Check the erasure status and the failing store or step. Fix the cause of the failure. |
| `erasure_recovery_needed` | `error` | Critical (alert P1) | The `erasure_base.mark` marker changed or the journal contains entries missing from the database. `/readyz` returned `503`. Run `oxi-auth-server recover` as described in section 3.4. |
| `erasure_replay_stopped` | `error` | Critical (alert P1) | Journal replay stopped at a damaged, missing or conflicting entry. `/readyz` continues to return `503`. Identify the cause (`unreadable_line`, `journal_too_short` or `conflicting_lines`) and follow the steps in section 3.4. |
| `erasure_recovery_stop_cleared` | `warn` | High (audit) | An operator explicitly cleared the persisted `ReplayStop` and rewound the journal cursor using `clear-recovery-stop`. `/readyz` continues to return `503` until `recover` finishes. Run `oxi-auth-server recover` again and verify the result. |

### 4.10. Telephony (calls and fallback SMS)

| Event (`name`) | Level | Urgency | On-call response |
| --- | --- | --- | --- |
| `phone_call_fallback` | `warn` | Medium (alert if the proportion increases) | The primary voice call or flash call failed or timed out. The server sent the code automatically by fallback SMS. Isolated events are normal. If the proportion increases, check the availability and timeout of the primary voice gateway. |
| `phone_delivery_failed` | `error` | High (alert) | Neither a call nor a fallback SMS delivered the code to the phone. Check both telecom providers, credentials, limits and account balances. |
