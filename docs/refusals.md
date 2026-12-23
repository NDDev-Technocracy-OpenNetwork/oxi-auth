# Why a request or right was refused

Stable machine-readable `error` codes for screens and services of a project. Every HTTP error response carries `{ "error": "<code>", "message": "<text>" }` (work delegation refusals may also carry `last` or `permissions`). A code keeps its meaning in every later release; new codes may appear, so screens should show an unknown code as a generic refusal. The `message` next to a code is for developers and may change; internal database errors, secrets, passwords, key identifiers, and third-party verification details are never exposed in HTTP responses.

## Rights: may not do it

What the person gets when a right is missing at a place (`AuthError::Denied`). The full reason goes to the audit log, see [In the audit log](#in-the-audit-log).

| Status | `error` | What it means | What to show |
|---|---|---|---|
| 404 | `not_found` | There is no such place, or it belongs to another organization. The two are never told apart | Not found |
| 403 | `permission_missing` | No role or addition gives it here, or a deny closes it | Ask whoever assigns roles |
| 403 | `step_up_required` | The permission needs the person to confirm who they are | Ask to confirm, then repeat |
| 403 | `place_closed` | Work here or above is suspended | Say so |
| 403 | `account_inactive` | The person is blocked, or suspended in this organization | Say so |
| 403 | `delegation_inactive` | The work handed to the agent was taken back or has ended | For agents |
| 403 | `subject_refused` | A rule of the project about this very subject says no | Ask the project |

## Rights: may not give it that way

What somebody gets who hands out roles, changes them, invites, returns a member, or moves a place (`AuthError::Refused`). They manage rights, so the answer may say more.

| Status | `error` | What it means |
|---|---|---|
| 403 | `exceeds` | Somebody would gain what the actor does not have there. The text names the permissions |
| 403 | `own_rights` | Nobody changes their own rights |
| 403 | `own_role` | Nobody changes a role they have |
| 403 | `only_owner` | Only an owner makes, stops, or removes an owner |
| 403 | `actor_inactive` | The actor has no rights in this organization any more |
| 409 | `last_owner`, `last_owner_guard` | An organization keeps one owner who has no end |
| 409 | `owner_has_deny` | An owner has no denies: lift them first |
| 409 | `too_many_wearers` | More than a thousand people would have to be compared. An owner may do it |
| 409 | `conflict` | It is given already, or the role is in use |
| 400 | `unknown_permissions` | The permission is retired, or this release does not know it |
| 400 | `deny_only_at_root` | The permission works everywhere, so it is denied only for the whole organization |
| 400 | `owner_only_at_root` | An owner owns the whole organization |
| 400 | `owner_role_has_no_list` | The role of the owner gives everything and is neither edited nor closed |
| 400 | `root_does_not_move`, `place_under_itself` | The place cannot go there |
| 400 | `different_people` | The rows before and after belong to different people |
| 404 | `not_found` | No such role, member, place, or row in this organization |
| 400 | `missing_subject_token` | Service or Operator call to `/v1/auth/can` omitted `subject_token` |
| 400 | `invalid_questions` | `/v1/auth/can` question list is empty or exceeds the maximum batch size |
| 503 | `busy` | Somebody else is changing the rights. Repeat after a second (`Retry-After: 1`) |

## In the audit log

`reason` of an entry `auth.access_denied`. Show it to whoever may read the log, never to the refused person.

| `reason` | What happened |
|---|---|
| `not_granted` | Nothing gives the permission at the place |
| `forbidden` | A personal deny closes it |
| `unknown_permission` | This release does not know the code |
| `unknown_place`, `other_organization` | Such a place is not in this organization |
| `not_member` | The person has never been here or has left |
| `person_inactive`, `membership_inactive` | Blocked everywhere, or suspended here |
| `place_closed` | The place or one above it is suspended |
| `confirmation_required` | Everything else was right, the confirmation was missing |
| `not_for_performer` | The permission is not for a service, or not for an agent |
| `not_delegated`, `delegation_inactive` | The agent was not given it, or no longer |
| `refused_by_rule`, `rule_failed` | A rule of the project said no, or could not answer |

An entry `auth.rights_change_refused` records a refusal by the handout or membership-change rules (`exceeds`, `own_rights`, `own_role`, `only_owner`, `last_owner`, `last_owner_guard`, `owner_invitation_forbidden`, `too_many_wearers`, and the other codes above) together with the permission and basis that let the actor try it. Free-text reasons of personal denies are never written to the audit log.

An entry `auth.invitation_role_refused` says that somebody came in by an invitation without its role, because its author could no longer give it. `reason` is one of the codes above or `role_closed`, and the invitation keeps the same code in `role_refused`.

## Authentication, tokens, and sessions

| Status | `error` | What it means |
|---|---|---|
| 401 | `missing_credentials` | No `Authorization: Bearer` header or required authenticated session was presented |
| 401 | `invalid_credentials` | Wrong password, unknown account/client, invalid passkey assertion, or organization refused by this site |
| 401 | `invalid_token` | Access token, BFF sender proof, or `Authorization` header is invalid, expired, replayed, or duplicated |
| 401 | `invalid_dpop_proof` | DPoP proof header is missing, malformed, replayed, mismatched in method, URI, token hash, or bound session/token key thumbprint, or an access token used the wrong authorization scheme (emits `WWW-Authenticate: DPoP error="invalid_dpop_proof"`) |
| 401 | `invalid_claims` | Token claims do not match the expected structure |
| 401 | `invalid_session` | Refresh token or session is unknown, expired, or bound to another site or client |
| 401 | `session_revoked` | Session was closed or superseded by a security version bump |
| 423 | `session_locked` | Session is locked; reauthentication is required |
| 400 | `screen_pin_refused` | Screen PIN does not have the required digit count or is among trivially guessable PINs |
| 401 | `wrong_screen_pin` | Submitted screen PIN did not match; remaining attempts are reported until the session closes |
| 401 | `screen_pin_warning` | Submitted screen PIN did not match and reached the configured warning threshold |
| 429 | `screen_pin_paused` | Too many wrong screen PINs; wait `Retry-After` seconds before trying again |
| 409 | `screen_pin_not_set` | Cannot lock the screen before a screen PIN is set |
| 409 | `session_not_locked` | Cannot unlock a session whose screen is not locked |
| 403 | `step_up_required` | Fresh step-up authentication or MFA confirmation is required |
| 403 | `challenge_required` | Anti-bot challenge gate refused the anonymous request; supply a valid `X-Auth-Challenge` assertion |
| 403 | `interactive_principal_required` | Endpoint requires an interactive human session rather than a service principal |
| 403 | `insufficient_scope` | Service client or token does not carry the requested scope |
| 403 | `access_denied` | Action is refused for this caller (for example, self-signup disabled, invalid invitation, or not a representative) |
| 403 | `way_turned_off` | Requested sign-in method is turned off by project policy |
| 403 | `not_from_trusted_place` | Sign-in is allowed only from a trusted network or trusted computer |
| 400 | `invalid_network` | Trusted network CIDR is malformed |
| 400 | `network_bits_after_mask` | Trusted network CIDR has host bits set after the prefix mask |
| 400 | `network_too_wide` | Trusted network CIDR prefix is wider than the allowed maximum |
| 409 | `locks_out_author` | Trusted place change would lock out the caller's own current connection |
| 403 | `tenant_isolation_violation` | Request attempted to cross an organization boundary |
| 403 | `csrf_validation_failed` | CSRF or browser binding verification failed |
| 403 | `cross_site_request` | State-changing request came from an untrusted cross-site page |
| 403 | `device_confirmation_required` | Too many failed sign-in attempts from unknown devices; confirm this device by email or phone code |
| 403 | `address_proof_required` | Password matched, but the address came unproved from an older system; verify the sent email code before signing in |
| 403 | `second_factor_locked` | Too many wrong second-factor codes from unknown devices; use a known device, recovery code, or employee assistance |
| 400 | `mixed_credentials_rejected` | Conflicting authentication credentials were sent together |
| 400 | `browser_is_not_an_app` | Browser request attempted to sign in as a native `app` client |
| 400 | `invalid_tenant_header` | `X-Tenant-Id` header is malformed or not a UUID |
| 421 | `unknown_site` | Request host or origin does not match any configured site |

## Second factors, passkeys, email and phone codes, and recovery

| Status | `error` | What it means |
|---|---|---|
| 401 | `invalid_totp_code` | Submitted TOTP code does not match |
| 401 | `totp_replay_detected` | TOTP step was already accepted |
| 404 | `pending_factor_expired` | Pending TOTP enrollment was not found or expired |
| 401 | `invalid_recovery_code` | Submitted recovery code is invalid or already burned |
| 401 | `invalid_mfa_challenge` | MFA challenge is invalid, consumed, expired, or cannot be used to send the requested code |
| 401 | `invalid_email_otp` | Email or phone one-time code is invalid, consumed, or expired |
| 403 | `email_otp_not_mfa` | Email code cannot satisfy MFA or step-up requirements |
| 400 | `missing_mfa_factor` | MFA completion request omitted both `code` and `recovery_code` |
| 400 | `purpose_not_allowed` | Code purpose is not allowed on this endpoint (for example, `second_step` on phone codes, or `sign_in`/`second_step` on email OTP verification) |
| 401 | `passkey_error` | WebAuthn passkey ceremony or challenge verification failed |
| 401 | `address_not_proved` | Address proof is unknown, consumed, expired, or from another organization |
| 401 | `invalid_recovery_token` | Recovery token is unknown, consumed, expired, or invalid at this site |
| 403 | `recovery_pending` | Password recovery requires confirmation by an organization employee |
| 403 | `takes_part_elsewhere` | Person belongs to another organization as well, so one organization cannot assist recovery alone |
| 404 | `address_unknown` | No account signs in with this address (only when the project enables open address lookup) |
| 404 | `name_unknown` | No account signs in with this project-defined name (only when the project enables `shows_masked_email` with `tells_unknown_address`) |
| 400 | `invalid_name` | Submitted project-defined name is empty, exceeds 128 characters, or contains control characters |
| 403 | `addresses_by_employee_only` | Only an employee may change addresses in this organization |
| 409 | `contact_taken` | Another account has already confirmed this contact |
| 409 | `last_auth_method_guard` | Cannot remove the last remaining authentication method |

### Email delivery and verification

Use the route and the error code together. For `429 rate_limited`, `Retry-After` gives the wait in seconds for the limit reached. Other limits can still apply when it ends.

* **Sending again.** If `/v1/auth/mfa/email/start` or a repeat request for imported address proof at `/v1/auth/login` hits the send limit, no replacement is issued. Keep the IDs from the last successful send. An unspent code remains usable within its original time and attempt limits.
* **Checking a code.** A 429 from `/v1/auth/email-otp/verify` or `/v1/auth/mfa/complete` gives no assurance that the code can be tried again. A `401 invalid_email_otp` can mean a wrong, exhausted, expired or spent code. Each code allows at most five checks. After five incorrect entries, even the correct code fails.
* **Time left.** An email code lasts up to 600 seconds. For MFA the original sign-in challenge must also be live (300 seconds by default from the first step). A resend never extends that challenge. Start sign-in again if it expires.

## Passwords

Refusals from `PasswordGate` name the reason and never repeat the password, account, or project name.

| Status | `error` | What it means |
|---|---|---|
| 400 | `invalid_password_input` | Password is empty or exceeds the maximum byte length |
| 400 | `password_policy_violation` | Password does not meet the minimum length policy |
| 400 | `password_breached` | Password appears in the local breached-password list |
| 400 | `password_too_simple_word` | Password is built from common guessable words |
| 400 | `password_too_simple_keyboard` | Password follows a keyboard row or pattern |
| 400 | `password_too_simple_sequence` | Password is a sequence of neighbouring letters or digits |
| 400 | `password_too_simple_repetition` | Password repeats the same characters or short block |
| 400 | `password_too_simple_digits` | Password consists mostly of digits |
| 400 | `password_too_simple_identifier` | Password contains the account or service name |
| 503 | `password_check_unavailable` | Breach lookup could not run; the password was not saved |
| 503 | `password_queue_full` | Password verification queue is saturated; retry after `Retry-After` |
| 500 | `password_hash_failed` | Internal password hashing failure |
| 500 | `weak_password_hash` | Stored or imported password hash failed internal Argon2id PHC validation |

## External providers (OAuth, OIDC, Apple, Telegram)

| Status | `error` | What it means |
|---|---|---|
| 400 | `oauth_error` | Unknown provider, unallowlisted `redirect_uri`, or disallowed/missing scopes |
| 400 | `pkce_violation` | PKCE code challenge method other than `S256` |
| 401 | `invalid_oauth_state` | OAuth state is invalid, consumed, expired, or `redirect_uri` mismatched |
| 401 | `oauth_verification_failed` | External provider response or ID token failed verification (exact cause goes to the audit log only) |
| 403 | `oauth_link_mismatch` | Authenticated session does not match the initiator of the account-link flow |
| 403 | `membership_required` | Account does not participate in this organization; an invitation is required |
| 409 | `identity_already_linked` | External identity is already linked to another user |
| 409 | `existing_account` | Address already belongs to an existing account (OAuth sign-in with verified address, `address_validation` start when open address lookup is enabled, or accepting an invitation without signing in as that account); sign in instead |
| 401 | `telegram_auth_failed` | Telegram Mini App launch data failed validation or signature verification |
| 401 | `telegram_replay_detected` | Telegram Mini App assertion was already used |
| 502 | `oauth_upstream_error` | Upstream identity provider was unreachable or returned an invalid response |

## Contacts

Contact validation errors never echo the submitted email address or phone number.

| Status | `error` | What it means |
|---|---|---|
| 400 | `contact_empty` | Contact value is empty |
| 400 | `contact_too_long` | Contact value exceeds the length limit |
| 400 | `contact_control_character` | Contact value contains a line break or control character |
| 400 | `contact_email_missing_at` | Email address has no `@` |
| 400 | `contact_email_name_not_latin` | Characters before `@` are not Latin |
| 400 | `contact_email_name_quoted` | Quoted mailbox local-parts are not supported |
| 400 | `contact_email_name_invalid` | Local-part before `@` is empty, too long, or contains disallowed characters |
| 400 | `contact_email_domain_invalid` | Domain part after `@` is not valid |
| 400 | `contact_phone_letters` | Phone number contains letters |
| 400 | `contact_phone_extension` | Phone number contains an extension |
| 400 | `contact_phone_character` | Phone number contains a disallowed character |
| 400 | `contact_phone_too_short` | Phone number is too short |
| 400 | `contact_phone_too_long` | Phone number is too long |
| 400 | `contact_phone_wrong_length` | Phone number has the wrong number of digits for its country |
| 400 | `contact_phone_country_code` | Phone number has an unknown country calling code |
| 400 | `contact_phone_not_assigned` | Phone number is not valid in its country numbering plan |
| 400 | `contact_unknown_country` | Default country code is not a known two-letter region |
| 500 | `contact_stored_key_malformed` | Stored contact lookup key in the database is malformed |
| 500 | `contact_stored_key_outdated` | Stored contact lookup key does not match the current canonicalization rule |

## Consents and privacy

| Status | `error` | What it means |
|---|---|---|
| 404 | `consent_no_such_version` | Document has no such version |
| 404 | `consent_no_such_text` | Version has no text in the requested language |
| 404 | `consent_nothing_pending` | Pending consent secret is unknown, already claimed, or expired |
| 403 | `consent_representation_ended` | Representative may no longer decide for this person |
| 403 | `consent_own_representative` | A person cannot be their own representative |
| 403 | `consent_representative_without_account` | Representative needs an account of their own |
| 409 | `consent_outdated_version` | Newer version of the document came into force |
| 409 | `consent_request_taken` | Idempotency request key was already used with different content |
| 409 | `consent_withdrawal_not_now` | Project policy does not allow withdrawing this consent now |
| 409 | `consent_too_many_pending` | Too many pending consent documents wait for one account |
| 409 | `consent_clock_behind` | Server clock is behind the last recorded withdrawal |
| 500 | `consent_pending_term` | Configured pending consent retention period is outside the allowed server bounds |
| 409 | `legal_hold_active` | Erasure is blocked by an active legal hold |

## Joined records (merges)

| Status | `error` | What it means |
|---|---|---|
| 403 | `rights_missing` | Caller lacks rights to merge or separate these records |
| 403 | `administrator_needed` | Merging blocked or suspended records requires an administrator |
| 403 | `proof_needed` | Fresh complete sign-in proof for the other record is required |
| 403 | `confirmation_needed` | Record holder must confirm the merge plan by email code |
| 403 | `refused_by_rule` | Project merge policy refused this merge |
| 409 | `swap_or_strengthen_sign_in` | Target record has weaker sign-in protection than the merged record; swap them or strengthen sign-in first |
| 409 | `entrance_not_allowed` | Requested entrance cannot stay active because it was not proven now or would weaken sign-in |
| 409 | `owner_with_deny` | Merge would give an organization owner a personal deny; lift the deny first |
| 409 | `too_large` | Too many rows would be moved in a single merge |
| 409 | `not_possible` | Records cannot be merged or separated (same record, closed record, or inconsistent rows) |
| 409 | `undo_expired` | Merge undo window has expired |
| 409 | `undo_later_merge_first` | A later merge involving one of these records must be undone first |
| 409 | `already_undone` | Merge was already undone |
| 409 | `update_needed` | Stored merge record uses a newer format or change kind unsupported by this release |
| 409 | `plan_outdated` | Account state changed after the merge plan was prepared; request a fresh plan |
| 409 | `no_confirmation_address` | Record that must confirm the merge has no primary verified email address |
| 503 | `merge_rule_failed` | Project merge policy could not answer; the merge was refused (emits technical event `merge_rule_failed`) |

## Erasure

| Status | `error` | What it means |
|---|---|---|
| 400 | `erasure_grace_beyond_term` | Requested grace period exceeds the statutory erasure deadline |
| 400 | `erasure_return_before_request` | Grace return date is before the request time |
| 400 | `erasure_date_not_allowed` | Erasure return date can only be shortened after a restore and not into the past |
| 400 | `erasure_numbers_missing` | Project identifiers required to seal the erasure were not provided for every person record |
| 403 | `erasure_own_hold` | Nobody may place or release a hold on their own erasure |
| 404 | `erasure_no_such_hold` | Named erasure hold was not found |
| 409 | `erasure_joined` | Record was joined into another person; act on the kept record instead |
| 409 | `already_erased` | Person is already erased |
| 409 | `erasure_already_requested` | Person already has an active erasure request |
| 409 | `erasure_too_late` | Point of no return has passed; cannot cancel, hold, or move the date |
| 409 | `erasure_over` | Erasure request has already finished or been cancelled |
| 409 | `erasure_another_restore` | Request is not waiting after the named restore |
| 409 | `erasure_not_sent` | Erasure line has not been confirmed by the journal yet |
| 409 | `erasure_waiting` | Person is still within the grace period to cancel erasure |
| 409 | `erasure_holds_not_confirmed` | Operator has not confirmed active holds after a database restore |
| 409 | `erasure_not_waiting` | Erasure request is not in the waiting stage |
| 409 | `erasure_not_finished` | Erasure has not started, has no active steps, or still has unfinished steps |
| 409 | `erasure_step_not_ready` | Erasure step belongs to another erasure or cannot start in the current order |
| 503 | `erasure_replay_stopped` | Erasure journal replay stopped on a damaged, too-short, or conflicting journal; service is not ready (emits technical event `erasure_replay_stopped`) |

## Services, access keys, agents, and work delegations

Work endpoints return `WorkRefusedResponse` (`error`, `message`, and optional `last` or `permissions`). Missing rights reuse the codes in [Rights: may not do it](#rights-may-not-do-it).

| Status | `error` | What it means |
|---|---|---|
| 401 | `invalid_api_key` | Access key is unknown, malformed, expired, revoked, belongs to a disabled holder, or was presented at the wrong site or door |
| 409 | `key_not_changed` | Access key issue, replacement, or revocation was refused (holder disabled, two active keys exist, term ended, invalid overlap, unknown key, or key already ended) |
| 403 | `service_required` | Only a service access key may mint a service token at `/v1/auth/oauth/token` |
| 403 | `token_refused` | Service access key cannot mint a token for the requested audience or expires in less than a second |
| 400 | `delegation_required` | Agent work request omitted `as_agent` with `delegation_id` and `generation` |
| 400 | `invalid_key` | Digest key, subject kind/id, or cursor pair (`after_number` and `after_state`) is invalid |
| 400 | `term_in_past` | Delegation expiry is not in the future |
| 400 | `nothing_delegated` | Delegation lists no permissions |
| 400 | `unknown_permissions` | Delegation names permissions retired or unknown to this release |
| 403 | `delegation_inactive` | Delegation ended, expired, was replaced, or belongs to another agent |
| 403 | `step_up_required` | Delegated permission requires fresh confirmation (`permissions` lists which ones) |
| 403 | `not_for_agents` | Action cannot be delegated to or performed by an agent |
| 404 | `delegation_not_found` | Delegation was not found in this organization |
| 409 | `stale_parent` | Subject state has moved on (`last` carries the current accepted state) |
| 409 | `command_conflict` | Command key or delegation ID was already used with different content |
| 409 | `agent_unavailable` | Agent is disabled or unavailable |
| 409 | `chain_differs` | Known receipt chain does not match accepted states (`last` carries the current accepted state) |
| 500 | `internal` | Internal work store invariant error |

## Request validation, rate limits, availability, and server errors

| Status | `error` | What it means |
|---|---|---|
| 400 | `invalid_request` | Query, path, form, or request parameters failed validation |
| 400 | `invalid_header` | Request carried duplicate or malformed security or proxy headers |
| 400, 500 | `invalid_config` | `400` when a domain/store parameter is invalid; `500` when an external provider registration on the server is misconfigured (also emits technical event `invalid_config`) |
| 404 | `not_found` | Requested resource or route was not found |
| 409 | `conflict` | State conflict or unique constraint violation |
| 429 | `rate_limited` | Rate limit exceeded; retry after `Retry-After` |
| 503 | `busy` | Contended organization or row lock timed out; retry after `Retry-After: 1` |
| 503 | `store_unavailable` | PostgreSQL, mail, or phone backend temporarily unavailable or not configured |
| 503 | `no_signing_key` | No signing key is currently allowed to sign |
| 503 | `keys_unavailable` | Token verifier (`oxi-auth-verify`) has no fresh signing keys available |
| 500 | `invalid_cookie` | Server failed to construct a response cookie or device header |
| 500 | `invalid_totp_config` | Server TOTP configuration or step counter invariant failed (emits technical event `invalid_totp_config`) |
| 500 | `key_rotation_mismatch` | Signing key ring contradicts persisted key metadata (emits technical event `key_rotation_mismatch`) |
| 500 | `serialization_error` | Internal data serialization or stored row decoding failed |
| 500 | `sealing_error` | Internal encryption or decryption envelope operation failed |
