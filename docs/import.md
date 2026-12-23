# Import people, passwords and sessions from an existing project

`oxi-auth` provides a general-purpose import interface for migrating any existing project in stages without service downtime. It includes `ImportStore` and `ImportAdapter` in `oxi-auth-core`, `store::import_people_batch` and `store::rollback_import_batch` in `oxi-auth-pg`, and the commands `oxi-auth-server import-people`, `import-people rollback` and `finish-import`.

The canonical JSONL stream `v = 1` (`ImportLine`) is the first ready-to-use adapter. It was used to migrate `1.x` schemas. Projects with their own schema can export records as JSONL `v = 1` or implement the `ImportAdapter` trait for their own rows and call `ImportStore` or `store::import_people_batch` directly in a shared PostgreSQL transaction.

---

## 1. Prepare for the import

1. Apply the migrations (`oxi-auth-server migrate`) and create the organizations, places, roles and consent document versions referenced by the export.
2. Set the database connection variables and a stable pseudonym salt.
   - `OXI_AUTH_DATABASE_URL` selects the tenant role.
   - `OXI_AUTH_IDENTITY_DATABASE_URL` selects the identity role.
   - `OXI_AUTH_PSEUDONYM_SALT_FILE` points to a file containing a salt of at least 16 characters. Keep it unchanged across import runs.
3. Enable imported password hashes on the server with `OXI_AUTH_IMPORTED_PASSWORDS=true`. Only Argon2id v19 hashes within policy are accepted (`<= 64 MiB`, `<= 4` threads, `m * t <= 3 * 64 MiB`, digest length `>= 16` bytes). Unsupported hashes and inputs (`bcrypt`, plaintext or excessive parameters) are discarded and reported in `left_out.password_not_accepted`.

---

## 2. Common interchange format (JSONL adapter example for `v = 1`)

`import-people` reads a JSON Lines stream with one JSON record per person and a maximum of 1 MiB per line. Each line describes the person's complete current state. Partial updates are unsupported. Unknown fields and missing required fields cause rejection to prevent an incomplete export from accidentally deleting contacts or roles. The report contains only UUIDs, counts and stable reason codes. It excludes names, email addresses, phone numbers and passwords.

The following record represents an active user in the `1.x` format with `v = 1`.

```json
{
  "v": 1,
  "id": "01900000-0000-7000-8000-000000000001",
  "state": "active",
  "name": "Dana Rider",
  "locale": "ru",
  "created_at": "2021-03-04T09:00:00Z",
  "contacts": [
    { "kind": "email", "value": "user@example.org", "proved_at": "2021-03-04T09:05:00Z" },
    { "kind": "email", "value": "old@example.org", "proved_at": "2020-01-10T09:00:00Z", "use": "former" }
  ],
  "password_hash": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "password_version": 1,
  "memberships": [
    {
      "organization": "01900000-0000-7000-8000-111111111111",
      "state": "active",
      "requires_second_factor": false,
      "roles": [
        { "role": "<role_uuid_or_code_or_owner>", "place": "01900000-0000-7000-8000-111111111111" }
      ]
    }
  ],
  "consents": [
    {
      "document": "terms",
      "organization": "01900000-0000-7000-8000-111111111111",
      "version": "2021-01",
      "language": "ru",
      "method": "checkbox_app",
      "accepted_at": "2021-03-04T09:05:00Z",
      "withdrawn_at": null
    }
  ]
}
```

The following fields and states determine how the importer handles a record.

- `v` identifies the format version (`1`).
- `id` is the person's stable UUID from the source project. It stays unchanged so the project's foreign keys continue to reference that person.
- `state`:
  - `"active"`, `"blocked"`
  - `{"leaving": {"asked_at": "...", "until": "..."}}` marks a pending erasure with the original dates (`until >= asked_at`).
  - For `{"merged": {"into": "<target_uuid>"}}` and `"erased"`, include only `v`, `id` and `state`. Omit all personal data.
- `contacts`:
  - A date in `proved_at` identifies a verified address (`sign_in`).
  - `proved_at: null` identifies an unverified address (`awaits_proof`). On the first sign-in with the correct password the server sends a verification code and responds with `403 address_proof_required`.
  - `"use": "former"` requires `proved_at` and identifies a former address of a merged record. It cannot be used to sign in.
- An accepted `password_hash` is stored with the prefix `imported:`. After address verification, the next successful password check replaces the hash with the server's own Argon2id hash. This replacement preserves the password version.
- `password_version` specifies the password version in the source system. If the system has no counter, omit the field or pass `null`. When storing a password for the first time, the server uses the supplied version with a minimum of 1. Without a version number, the first version is 1.

### Password versions on repeat imports

On repeat imports the server considers both the hash and the version in the export. If both remain unchanged, importing again leaves the password and its version untouched. If the password changed in Oxi Auth after the previous import, the server keeps the local password and lists `password` in `kept`.

When writing a changed hash or a new version of the same password, the server increments the current number by one. If the number in the export is higher than that result, the server uses the exported number.

| Action | Version in the export | Version in Oxi Auth after the operation |
| --- | --- | --- |
| Import the password for the first time | 7 | 7 |
| Import a different hash with a lower number | 4 | 8 |
| Repeat the same export | 4 | 8 |
| Change only the number in the export | 12 | 12 |
| Change the password locally to version 13, then import again | 15 | 13, with `kept` containing `password` in the report |

### First sign-in with an unverified email address and `SignInRules::staff_admin()`

In the test environment the first sign-in required **two emails**. The next sign-in on the same device required **one more email**. The person has one email address with `proved_at: null` and an imported Argon2id hash. Neither TOTP nor a passkey is enrolled. The `staff_admin()` policy itself requires the second step even if the membership has `requires_second_factor: false`.

All requests below use `POST`. Until MFA completes successfully, the server creates no session, issues no access token and sets no cookie.

1. Submit the existing password to `/v1/auth/login`. The server sends the first email and returns `403 address_proof_required` with a `challenge_id`. The hash remains unchanged.
2. Send `challenge_id`, `purpose: address_validation` and the `code` from the first email to `/v1/auth/email-otp/verify`. A `200` response with `verified: true` confirms the contact. The address moves from `awaits_proof` to `sign_in`. The hash is still unchanged.
3. Repeat `/v1/auth/login` with the same password. The server replaces the imported hash and returns `202` with `mfa_required: true`, `mfa_challenge_id` and a single method, `email_code`. This request does not send the second email.
4. Submit `mfa_challenge_id` to `/v1/auth/mfa/email/start`. The server sends the second email and returns `200` with a separate `email_challenge_id`.
5. Submit both MFA identifiers and the `email_code` from the second email to `/v1/auth/mfa/complete`. The `200` response contains an access token and sets the session cookie.

On the next sign-in, start at step 3. The address is already verified and the hash has already been replaced. Even with the device cookie, request a new MFA code and complete sign-in. The [`staff_admin_requires_separate_email_mfa_after_imported_address_proof`](../crates/oxi-auth-axum/tests/rooms/imported_passwords.rs) test covers both sign-ins.

---

## 3. Dry run (`--dry-run`), structured report and live import

Always run a preview before writing data (`--dry-run`, also available as `--check`). It runs exclusively in read-only PostgreSQL transactions and **writes no rows to any database table**. It checks the input JSONL, contact and UUID conflicts, previously imported records and password policies.

```bash
oxi-auth-server import-people --dry-run < export.jsonl
```

The last line of stdout contains a structured JSON report without personal data.

```json
{
  "batch_id": null,
  "dry_run": true,
  "written": false,
  "lines": 5,
  "would_create": 3,
  "would_update": 0,
  "created": 0,
  "updated": 0,
  "already_imported": 0,
  "unchanged": 0,
  "skipped": 2,
  "conflicts": 1,
  "errors": 1,
  "refused": { "address_taken": 1, "missing_field": 1 },
  "kept": {},
  "left_out": { "password_not_accepted": 1 },
  "sign_in": { "password": 2, "code_only": 1 }
}
```

The report includes the following fields.

- `batch_id` is `null` for `--dry-run` and the UUID of the new batch for a live import (stored in `imported_person.batch_id`).
- `dry_run` and `written` identify the run mode (`true`/`false`).
- `would_create` and `would_update` count planned changes. `created` and `updated` count actual changes. With `--dry-run`, both `created` and `updated` are always `0`.
- `already_imported` (`unchanged`) counts previously imported records that have not changed.
- `skipped` = `conflicts + errors` counts rejected records, split into data conflicts and format or reference errors. See `refused` for the full breakdown.
- `kept` lists parts of a record modified locally since the previous import and preserved without overwriting.
- `left_out` lists noncritical fields that the importer discarded, such as `password_not_accepted` or an invalid contact.
- `sign_in` breaks down sign-in options after import (`password`, `code_only`, `password_and_proof`, `needs_help`, `no_membership`, `blocked`, `merged`, `erased`).

Run the live import with the default batch portion size (`DEFAULT_PORTION = 200`).

```bash
oxi-auth-server import-people < export.jsonl
```

Save the returned `batch_id` so you can safely roll back this batch before users start signing in.

---

## 4. Fail-closed batch rollback (`import-people rollback`)

If an exported batch contains an error, you can roll it back by `batch_id`. First preview the rollback with `--dry-run`.

```bash
oxi-auth-server import-people rollback --batch-id <batch_uuid> --dry-run
```

Rollback is strictly **fail-closed**.

- A person in the batch is eligible only if they **have never signed in** (`first_signed_in_at IS NULL`), have no sessions (`session`, `exchanged_session`), have had no changes to `security_epoch`, their profile, password or contacts, have not set up 2FA, OAuth or a PIN, and have not taken part in merges (`person_merge`), erasures (`erasure_request`), invitations, delegations or key operations. No later batch may have updated the record (`last_batch_id == batch_id`). The person must not be the organization's last permanent owner.
- By default, without `--skip-active`, if even one person in the batch has signed in or changed, the command **changes no rows in the database**, exits with a nonzero status and prints a JSON report with `"aborted": true` and the exact `skipped_active` list of UUIDs and reason codes.

```json
{
  "batch_id": "01900000-0000-7000-8000-999999999999",
  "dry_run": false,
  "found": 100,
  "eligible": 98,
  "rolled_back": 0,
  "aborted": true,
  "skipped_active": [
    { "person_id": "01900000-...", "reasons": ["signed_in", "has_sessions"] },
    { "person_id": "01900000-...", "reasons": ["contacts_changed"] }
  ]
}
```

- Pass `--skip-active` to leave people who have signed in or changed untouched and roll back only the untouched records in the batch.

```bash
oxi-auth-server import-people rollback --batch-id <batch_uuid> --skip-active
```

For each eligible record, one transaction deletes `contact`, `password_credential`, `consent_dossier`, one-time records, `role_assignment`, `membership`, `imported_person` and `person`. This frees addresses and UUIDs so the corrected export can be imported again with the same UUIDs. The immutable `audit_log` is retained.

---

## 5. Measurements for 200,000 people

The following measurements come from a real PostgreSQL 19 instance (`database_tests::import_scale`).

| Metric | Value |
|---|---|
| Full import of 200,000 people | ~2 min 25 s (~1,382 people/s, linear from 50,000 to 200,000) |
| Import process memory (RSS) | ~23 MiB while streaming (peak 30.6 MiB) |
| PostgreSQL 19 database size | ~475 MiB (tablespace ~497 MiB) |
| Temporary `imported_person` table | ~145 MiB (fully cleared by `finish-import`) |
| Wait for the rights queue in `tx.change_rights()` with `DEFAULT_PORTION = 200` | Up to 488 ms (update transaction up to 559 ms in the worst case) |

---

## 6. Retries, moving addresses, `leaving` status and legacy session exchange

- **Retries and interrupted runs.** You can repeat `import-people` with the same file as often as needed. Unchanged records already imported are counted in `already_imported`. Local user changes are preserved (`kept`).
- **Moving an address between records.** If an address moved from A to B and row B precedes A, the command automatically rechecks deferred records at the end of the run.
- **Pending erasure (`leaving`).** The importer creates an actual `erasure_request` request (`stage = 'waiting'`) in a batch through `import_waiting_erasures`, closes sessions and blocks exchange of legacy tokens. If the user cancelled erasure locally (`give_back`), a subsequent import never puts them back into `leaving`.
- **Legacy session exchange and bridge (`exchanged_session`).** The `OlderSessionVerifier` port supports `POST /v1/auth/sessions/exchange`, protected by the multi-site `Host` middleware, and the library calls `open_bridge_session`, `check_bridge_session`, `renew_bridge_session` and `close_bridge_session`. Exchange is always forbidden when 2FA is required, after a change to `security_epoch`, in the `leaving` or `erased` state, and after `finish-import`.

---

An exchange can be retried within five minutes before the first session refresh. The site, place, `client_id`, client type (`browser` or `app`), and BFF and DPoP bindings must match. If DPoP is mandatory, include the `DPoP` header. The client creates a new proof with the same key for each retry.

The bridge reopens only an app session with the same site, place and `client_id` and no BFF or DPoP binding. On a mismatch, both exchange and bridge refuse the request and preserve the original session.

## 7. Finish the import (`finish-import`)

After shutting down the old system, run the following command once.

```bash
oxi-auth-server finish-import
```

The command clears `imported_person` and `exchanged_session` and prints the JSON object `{ "forgotten": N, "imported_passwords_left": M }`. If `imported_passwords_left > 0`, the command exits with a nonzero status to remind you to keep `OXI_AUTH_IMPORTED_PASSWORDS=true` enabled until the remaining hashes have been replaced.
