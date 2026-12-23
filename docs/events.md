# Events in the technical journal

Every event of the module has a constant name. The name is the same in every residency profile. The text next to it is for reading only: the `gdpr`, `kz-pd-strict` and `ru-fz152-strict` profiles replace it with `[REDACTED_FREE_TEXT]`.

**The names are a contract.** Alerts are set up by them. A name is never changed or given another meaning. A new situation gets a new name.

Besides the name an event may carry `error_category`, `status_class`, `route_template` and `trace_id`. `route_template` is the pattern of the route, such as `/v1/auth/login`, never the real path. `trace_id` is the one the client received in the `traceparent` header.

A wrong password or an expired code is not a failure of the service. It goes to the audit log of the tenant (`audit_log` in PostgreSQL). In the technical journal it only shows as a request with `status_class` `4xx`.

## The server

| Event | What it means | What to do |
| --- | --- | --- |
| `server_started` | The server accepts requests | Nothing |
| `server_stopping` | It received SIGTERM or SIGINT and finishes open requests | Nothing, unless nobody stopped it |
| `breach_test_list` | New passwords are checked against the tiny list for tests, which protects nobody | Set `OXI_AUTH_BREACH_FILE` to the real list |
| `secret_file_permissions_wide` | A key, salt, providers, or password file is world-accessible or group-writable (`mode & 0o027 != 0`) | Restrict permissions to `0600` or `0400` (`0640`/`0440` when read by a service group) |
| `mail_not_configured` | The server was started without mail. Codes and invitations cannot be sent | Configure mail, unless nobody needs a letter |
| `trusted_proxies_empty` | No trusted reverse proxies were configured. Behind a reverse proxy all clients share its address for rate limiting | Set `trusted_proxies` to your proxy CIDR if running behind one |
| `consent_documents_none` | The project has named no documents, so nobody is asked to accept any | Nothing, unless the project has documents: give the builder a `ConsentPolicy` |
| `client_address_missing` | Requests come without the address of the client, so all people share one count of attempts. Only an application that embeds the module can cause it | Serve with `into_make_service_with_connect_info::<SocketAddr>()` |
| `server_failed` | It could not start, or stopped with an error | Read the line `oxi-auth-server fatal error` next to it |

## The local operator door

Operator comes in through a Unix socket (`OXI_AUTH_OPERATOR_SOCKET`), which the network cannot reach.

| Event | What it means | What to do |
| --- | --- | --- |
| `operator_door_open` | A key of Operator works, so the door is open | Nothing |
| `operator_key_ends_soon` | The last key of Operator ends in 14 days or less. Repeated once a day | Issue the next one with `operator-key replace` |
| `operator_door_shut` | The last key of Operator was revoked | Nothing, or issue one with `operator-key issue` |
| `operator_door_shut_by_term` | The term of the last key is over and nobody issued another one: Operator cannot come in | Issue one with `operator-key issue` on the server |
| `operator_door_failed` | A key works, but the door does not open. The text says why. Everything else works | Correct the folder: it belongs to the user of the server, one group enters it and nobody else |

## The key file

Written when the file is read again after SIGHUP. After a rejection the server keeps working with its previous keys.

| Event | What it means | What to do |
| --- | --- | --- |
| `key_file_reloaded` | The file is accepted | Nothing |
| `key_file_unreadable` | The file is missing or not readable | Check the path and the permissions |
| `key_file_syntax_error` | It is not valid JSON, or a field is there twice | Correct the file |
| `key_file_unknown_field` | It has a field this version does not know | Remove the field |
| `key_file_missing_field` | A required field is missing | Add the field |
| `key_file_wrong_value` | A value has the wrong type or form | Correct the value: a `kid`, or 64 hexadecimal digits |
| `key_file_key_refused` | The key was retired or revoked before, this `kid`/`key_id` changed key bytes, a sealing key failed sample decryption against stored secrets, or a removed sealing key still encrypts stored secrets | Create a new key with a new `kid`/`key_id`, verify `key_hex`, or run `rewrap-secrets` before removing a sealing key |

## Signing keys

Written when the situation begins and repeated every 10 minutes while it lasts.

| Event | What it means | What to do |
| --- | --- | --- |
| `signing_keys_in_order` | An earlier problem with the keys is over | Nothing |
| `new_key_waits` | The new key is published but may not sign yet, so the server is not ready | Wait; `/readyz` shows the seconds left |
| `next_key_waits` | The next key is published and will take over by itself | Nothing |
| `signing_with_retired_key` | This copy has not received the new key and signs with the old one | Give it the new key file within a day |
| `no_signing_key` | No key is allowed to sign, nobody can sign in. Also written for every request that failed because of it | Put a new key into the key file and send SIGHUP |
| `signing_key_rejected` | A key contradicts what the database knows about it | Create a new key with a new `kid` |
| `signing_keys_unreadable` | The keys cannot be read from PostgreSQL. A revocation does not reach this copy | Restore the database |

## Requests

One event for every request that failed because of the service or its configuration.

| Event | What it means | What to do |
| --- | --- | --- |
| `background_jobs_dropped` | Searches and letters that follow an answer were given up: too many at once, or too slow. `dropped` says how many since the last time | Look for somebody who tries names one after another, then at the database of the project and at the mail server |
| `person_finder_failed` | The project's `PersonFinder` returned an error or did not answer within five seconds | Check the database or service behind the project's `PersonFinder` |
| `store_unavailable` | PostgreSQL did not answer, or a letter was not sent | Restore the database. For a letter a `mail_...` event stands next to it |
| `busy` | Other changes of the same organization did not finish in time. Nothing was done, a repeat may succeed | Nothing, unless it lasts: look for a long transaction in PostgreSQL |
| `oauth_upstream_error` | An external sign-in provider did not answer | Check the provider |
| `merge_rule_failed` | The project's merge policy could not answer and the merge was refused | Check the service implementing `MergePolicy` |
| `password_hash_failed` | A password could not be hashed | Check the memory of the server |
| `password_queue_full` | More people were signing in than this server could check in time. They were told when to come back, and no attempt was counted | Nothing for a single peak. If it repeats, add cores or another copy of the server, or raise `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` |
| `password_check_unavailable` | A new password could not be checked for breaches and was not saved | Check the file in `OXI_AUTH_BREACH_FILE` |
| `serialization_error` | Stored data could not be read or written | Report a bug |
| `sealing_error` | A sealed answer could not be opened | Check that all copies have the same `sealing_keys` |
| `invalid_config` | A setting is wrong or missing | Correct the setting this route needs |
| `invalid_totp_config` | The settings of one-time codes are wrong | Correct the setting |
| `key_rotation_mismatch` | Two keys contradict each other | Compare the key file with `signing_keys` |
| `http_request_completed` | One HTTP request completed with bounded technical fields | Nothing |
| `request_failed` | Any other failure | Report a bug |

## Refused tokens

Written only at the `debug` level, because anyone can send a bad token. Turn it on with `RUST_LOG=oxi_auth.request=debug` while you look for the reason.

| Event | What it means | What to do |
| --- | --- | --- |
| `token_refused` | A token did not pass the check. The text names the reason, such as `audience_mismatch` | If a service of yours is refused, compare the issuer, the audience and the keys it uses |

## Keys of a service that checks tokens

Events emitted by standalone token verifiers are documented in `oxi-auth-verify`.

## Passwords at sign-in

The person signs in as usual, except in the first case.

| Event | What it means | What to do |
| --- | --- | --- |
| `imported_passwords_off` | Somebody with a password of an older project was refused, because the server does not check such passwords | Set `OXI_AUTH_IMPORTED_PASSWORDS=true` |
| `password_hash_not_replaced` | An old hash could not be replaced with a new one. The next sign-in tries again | Restore the database |
| `password_advice_unavailable` | The password could not be looked up among the breached ones, so the person got no advice to change it | Check the file in `OXI_AUTH_BREACH_FILE` |

## Requests from other sites

| Event | What it means | What to do |
| --- | --- | --- |
| `origin_differs_from_host` | A change was refused because `Origin` and `Host` name different sites | If people complain, check that the proxy keeps `Host` and that the site is allowed |
| `cross_site_request` | A page of another site tried to make a change for a signed-in person and was refused | Nothing; many of them may be an attack |

## Security

These are worth an alert. They come once for a closed session and once for a lock, not for every attempt. They never say whose session it was: the audit log of the tenant knows.

| Event | What it means | What to do |
| --- | --- | --- |
| `operator_key_outside` | Somebody showed a key of Operator at the ordinary address. We never do that, so the key has leaked or stands in a wrong setting. It was refused | Revoke the key at once and find out where its text was |
| `session_theft_detected` | A used refresh token came back too late or too often, or the one of a web server came from somebody else. The whole session is closed | A single one may be a broken client. Several at once: look for stolen tokens in the audit log |
| `second_factor_locked` | A hundred wrong codes in a row, and the password was already known. Devices without a second-factor mark are locked out until the person passes the second factor on a known device, uses a recovery code, or an employee or server command reopens them | Nothing: the person gets a letter. Many at once are an attack |
| `password_locked` | A hundred wrong passwords in a row. Devices the person has never used are locked out until a code by email, their own ones still work | Nothing: the person gets a letter. Many at once are an attack |
| `invitation_role_refused` | An invitation was accepted after its author lost the right to give the role, so the person joined without that role | Review the audit log if a role needs to be assigned by an active manager |

## Mail

Written for every attempt that failed. The request that asked for the letter fails with `store_unavailable`; a letter about the security of an account waits and goes again, in a minute at first and in an hour at most.

| Event | What it means | What to do |
| --- | --- | --- |
| `mail_server_unreachable` | No connection to the mail server, or it broke | Check the server and the network |
| `mail_server_timeout` | The server did not finish in time. The letter may have arrived | Check the server, raise `timeout_secs` |
| `mail_deferred` | The server asks to come back later | Wait; if it lasts, check its limits |
| `mail_encryption_failed` | No encryption, or a wrong certificate | Correct `host`, `encryption` or `trusted_ca_file` |
| `mail_credentials_refused` | The server does not accept our name and password or key | Correct them |
| `mail_sender_refused` | The server does not let us write from this address | Allow the address on the server or change the sender |
| `mail_sender_missing` | Neither the place nor the project has a sender | Add `sender` to the `mail` section |
| `mail_recipient_refused` | The address is invalid or unknown to the server | Nothing, unless there are many |
| `mail_content_refused` | The server does not accept the letter itself | Check the templates and the reputation of the domain |
| `mail_template_failed` | There is no template of this kind, or it failed | Correct the template |
| `mail_data_mismatch` | The data does not fit the kind of the letter | Report a bug |
| `mail_subject_invalid` | The subject has a line break or a control character | Report a bug |
| `mail_duplicate` | This letter was already accepted | Nothing |
| `security_letter_expired` | Letters about the security of accounts could not be sent for a day and were dropped. Without a `mail` section it comes every day | Look at the `mail_...` events before it, or add the `mail` section |
| `security_letters_stuck` | The database did not give out the security letters. The server tries again in half a minute | Restore the database |
| `leaving_entrance_finish_failed` | Finalizing a scheduled contact or external account removal failed for one person; the batch continued with the rest | Check PostgreSQL logs; the next pass retries automatically |
| `invitation_mail_failed` | An invitation letter could not be delivered to the mail server | Look at the `mail_...` event next to it and renew the invitation once mail recovers |

## Phone

Written when a voice/flash-call code delivery falls back to SMS or fails on both channels.

| Event | What it means | What to do |
| --- | --- | --- |
| `phone_call_fallback` | The primary voice call failed or timed out and the code was automatically sent via fallback SMS | Nothing for occasional calls; if frequent, check the voice call provider and its timeout |
| `phone_delivery_failed` | Neither the voice call nor the fallback SMS delivered the code | Check both telephony providers, credentials, and account balances |

## The stores

| Event | What it means | What to do |
| --- | --- | --- |
| `database_connections_short` | Written at the start. Two copies of the server, as during a deployment, may open more connections than PostgreSQL allows, and under load the database would refuse everybody | Raise `max_connections` or make the pools smaller, see Connections in the README |
| `database_pool_small` | Written at the start. The configured database pool allows fewer than 10 connections, so concurrent traffic may wait | Raise the pool size to at least 10 connections in production |
| `refresh_key_unknown` | A refresh token is signed with a key that is not in the key file, so the person has to sign in again | Give every copy the same `refresh_keys`, and keep an old key in `overlap_keys` |
| `refresh_counter_behind` | A refresh token is newer than its session: the database was restored from an older copy | Nothing if you restored it. Otherwise find out who changed the table |
| `postgres_unavailable` | `/readyz` got no answer from PostgreSQL | Restore the database |
| `event_not_taken` | The project has not taken an event of the module. It is offered again after a pause that grows up to 5 minutes, and later events wait behind it. The text says how many | Correct the receiver of events in the project |
| `audit_refusals_dropped` | Refusals are missing in the audit log: the database did not answer, or too many came at once. Told at most every 10 seconds, all of them when the server ends | Restore the database, note the time of the gap |
| `audit_rotation_failed` | The coming months of the audit log were not prepared. The server tries again in an hour, and three months are always ready | If it lasts, look for a long transaction in PostgreSQL |
| `audit_month_missing` | Entries wait in `audit_log_rest`, because their month is not prepared. Nothing is lost | Find out why the rotation did not run, or which clock is wrong |
| `valkey_counting_failed` | Valkey stopped counting attempts, so PostgreSQL does for the next 15 minutes. Everything works | Restore Valkey |
| `audit_write_failed` | An action of a user is missing in the audit log | Restore the database, note the time of the gap |
| `trusted_computer_idle_sweep_failed` | The background sweep that revokes idle trusted computers could not complete and will retry within a minute | Check PostgreSQL availability and locks if the warning repeats |

## Erasure

Events of the step-by-step erasure engine, post-restore replay, and `oxi-auth-journal`. None of them carry person IDs, tenant IDs, erasure IDs, or personal data.

| Event | What it means | What to do |
| --- | --- | --- |
| `erasure_journal_weak` | The journal works, but a line could still be taken out of it. The text says how | Take the named right from the access key of the server, or give the bucket Object Lock. See the README of `oxi-auth-journal` |
| `erasure_journal_damaged` | An object of the journal is not what the module has written. No erasure goes on until then | Read the journal: the answer names the place. The first version is still in a bucket with Object Lock; inspect it and run `acknowledge-journal-damage` only after verifying the incident |
| `erasure_journal_damage_acknowledged` | An operator explicitly recorded an acknowledgement for a damaged place in the erasure journal | Keep the incident record; any further change at that place stops the journal again |
| `erasure_journal_unreachable` | The external erasure journal did not answer. People are still served, and no new erasure starts until it returns | Check the journal storage and its network |
| `erasure_sending_stalled` | A sealed erasure stays in `sending` because the journal has not confirmed it. Nothing of the person is erased yet | Check the erasure journal; the server keeps retrying the same line |
| `erasure_step_keeps_failing` | An erasure step failed three times in a row and holds the erasure | Inspect the failing step in the erasure status and repair its store |
| `erasure_recovery_needed` | The database mark changed or the journal has lines this database does not know, so `/readyz` returns 503 | Run `oxi-auth-server recover` to replay the erasure journal |
| `erasure_replay_stopped` | Replaying the erasure journal stopped on an unreadable, missing, or conflicting line, so `/readyz` stays 503 | Inspect the named place in the erasure journal before opening the service |
| `erasure_recovery_stop_cleared` | An operator explicitly cleared a persisted `ReplayStop` and rewound the journal cursor; `/readyz` stays 503 until `recover` finishes | Re-run `oxi-auth-server recover` to re-verify the entire journal |
| `erasure_recovery_finished` | Replaying the erasure journal after a database restore is complete | Nothing |
