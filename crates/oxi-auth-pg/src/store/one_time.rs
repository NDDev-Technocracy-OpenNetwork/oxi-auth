//! Codes, unfinished steps, and replay guards (`OneTimeStore`).
//!
//! Using something up is one statement, so of two requests at once only one succeeds. Expired rows
//! are removed a few at a time by every write.

use chrono::{DateTime, Utc};
use oxi_auth_core::address_code::{
    ADDRESS_CODE_START_KIND, AddressCodePolicy, AddressCodeStartRecord, EMAIL_CODE_FAILURE_AREA,
    EMAIL_CODE_TTL, PendingAddressCodeMail, StartAddressCodeRequest, StartedAddressCode,
    UNKNOWN_ADDRESS_FAILURE_AREA, VerifiedAddressCode, VerifyAddressCodeRequest, email_target_hash,
    idempotency_hash, invalid_tenant_bucket, network_failure_bucket, network_request_bucket,
    new_email_challenge_id, stranger_email_code_limits,
};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction,
};
use oxi_auth_core::contact::{Contact, ContactKind};
use oxi_auth_core::mail::MailPlace;
use oxi_auth_core::one_time::{
    AddressProof, CODE_ATTEMPTS, ClaimedAddress, CodeChannel, CodeClaim, CodeOwner, CodePurpose,
    OneTimeCode, OneTimeRecord, OneTimeValue, ReplayGuard, hash_code_id, into_value,
};
use oxi_auth_core::people::ProvedContact;
use oxi_auth_core::ports::{AttemptStore, OneTimeStore};
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::secret::ct_eq_str;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::PgAuthStore;
use super::audit::record_audit_entry;
use super::contacts::find_proved;
use crate::db::{AuthTx, Identity, map_pg_err};

/// More than one write adds, so the tables do not grow. The rows are found first and removed by
/// `ctid`: a join with the subquery could read the whole table. A server whose clock is ahead must
/// not remove what still works for the others, so the clock of the database has a say as well.
const CLEANED_PER_WRITE: i64 = 2;

impl OneTimeStore for PgAuthStore {
    async fn put_value(&self, value: OneTimeValue, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        insert_value_in_tx(&mut tx, value, now).await?;
        tx.commit().await
    }

    async fn upsert_value(&self, value: OneTimeValue, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let res = upsert_value_in_tx(&mut tx, &value, now).await;
        tx.finish(res).await
    }

    async fn compare_and_swap_value(
        &self,
        expected_payload: &serde_json::Value,
        replacement: OneTimeValue,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        still_ahead(replacement.expires_at, now)?;
        let mut tx = self.db.identity_write().await?;
        let updated = sqlx::query(
            r#"
            UPDATE one_time_values
            SET payload = $5, expires_at = $6
            WHERE kind = $1
              AND id_hash = $2
              AND tenant_id = $3
              AND expires_at > $7
              AND payload = $4
            "#,
        )
        .bind(replacement.kind)
        .bind(&replacement.id_hash)
        .bind(replacement.tenant_id)
        .bind(expected_payload)
        .bind(&replacement.payload)
        .bind(replacement.expires_at)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(updated.rows_affected() == 1)
    }

    async fn read_value(
        &self,
        kind: &str,
        id_hash: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<serde_json::Value>> {
        let mut tx = self.db.identity_read().await?;
        let payload = sqlx::query_scalar(
            "SELECT payload FROM one_time_values WHERE kind = $1 AND id_hash = $2 AND expires_at > $3",
        )
        .bind(kind)
        .bind(id_hash)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(payload)
    }

    async fn take_value(
        &self,
        kind: &str,
        id_hash: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<serde_json::Value>> {
        let mut tx = self.db.identity_write().await?;
        let payload = sqlx::query_scalar(
            r#"
            DELETE FROM one_time_values WHERE kind = $1 AND id_hash = $2 AND expires_at > $3
            RETURNING payload
            "#,
        )
        .bind(kind)
        .bind(id_hash)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(payload)
    }

    async fn delete_value(&self, kind: &str, id_hash: &str) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query("DELETE FROM one_time_values WHERE kind = $1 AND id_hash = $2")
            .bind(kind)
            .bind(id_hash)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn put_code(&self, code: OneTimeCode, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let res = insert_code_in_tx(&mut tx, code, now).await;
        tx.finish(res).await
    }

    async fn put_code_with_audit(
        &self,
        code: OneTimeCode,
        audit: AuditEntry,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let res = async {
            insert_code_in_tx(&mut tx, code, now).await?;
            record_audit_entry(&mut tx, &audit).await
        }
        .await;
        tx.finish(res).await
    }

    async fn peek_code_owner(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<CodeOwner>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT tenant_id, person_id, claim
            FROM one_time_codes
            WHERE id_hash = $1 AND channel = $2 AND purpose = $3
              AND expires_at > $4 AND attempts_left > 0
            "#,
        )
        .bind(id_hash)
        .bind(channel.as_str())
        .bind(purpose.as_str())
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let claim: Option<serde_json::Value> = row.try_get("claim").map_err(map_pg_err)?;
        Ok(Some(CodeOwner {
            tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
            person_id: row.try_get("person_id").map_err(map_pg_err)?,
            claim: claim
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| AuthError::Serialization(e.to_string()))?,
        }))
    }

    async fn try_code(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<OneTimeCode>> {
        let mut tx = self.db.identity_write().await?;
        let code = try_code_in_conn(tx.conn(), id_hash, channel, purpose, now).await?;
        tx.commit().await?;
        Ok(code)
    }

    async fn spend_code(&self, id_hash: &str) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let spent = sqlx::query("DELETE FROM one_time_codes WHERE id_hash = $1")
            .bind(id_hash)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(spent.rows_affected() == 1)
    }

    async fn use_once(&self, guard: ReplayGuard, digest: &str, ttl_secs: u32) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        // A digest that has expired but is still here is taken over, not refused.
        let used = sqlx::query(
            r#"
            WITH cleaned AS (
                DELETE FROM used_once WHERE ctid = ANY (ARRAY(
                    SELECT old.ctid FROM used_once old
                    WHERE old.expires_at <= pg_catalog.statement_timestamp()
                      AND (old.guard, old.digest) <> ($1, $2)
                    ORDER BY old.expires_at LIMIT $4 FOR UPDATE SKIP LOCKED
                ))
            )
            INSERT INTO used_once AS seen (guard, digest, expires_at)
            VALUES ($1, $2, pg_catalog.clock_timestamp() + $3::bigint * interval '1 second')
            ON CONFLICT (guard, digest) DO UPDATE SET expires_at = EXCLUDED.expires_at
            WHERE seen.expires_at <= pg_catalog.clock_timestamp()
            "#,
        )
        .bind(guard.as_str())
        .bind(digest)
        .bind(i64::from(ttl_secs))
        .bind(CLEANED_PER_WRITE)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(used.rows_affected() == 1)
    }
}

/// Start an `address_validation` email code inside the caller's identity transaction.
///
/// Enforces the exact same rules and rate-limit buckets as `POST /v1/auth/email-otp/start`
/// (`sign_in_rules`, `tells_unknown_address` -> [`AuthError::ExistingAccount`], `network_requests`,
/// `network_failures`, and per-address/per-network email limits), persists the code in
/// `one_time_codes` inside `tx`, and returns [`StartedAddressCode`] carrying a
/// [`PendingAddressCodeMail`] instead of performing SMTP/Resend I/O inside the transaction.
///
/// After commit call `started.send_mail(sender, attempts, one_time).await?`. For background
/// delivery move `started.take_mail()` to the worker when present and have it call
/// `pending.send(sender, attempts, one_time).await?`. Drop the result on rollback.
/// The transaction only checks the limits. Both calls charge all three send limits and
/// claim this challenge before passing the letter to [`oxi_auth_core::mail::MailSender`].
///
/// With an idempotency key, a start after delivery replays the original `challenge_id`
/// without mail. A start before delivery completes can replace the challenge. A late
/// acknowledgement cannot update its replacement or refund a sent letter. Reusing the
/// key for another address fails with [`AuthError::Conflict`].
pub async fn start_address_validation<A: AttemptStore + ?Sized>(
    tx: &mut AuthTx<'_, Identity>,
    attempts: &A,
    policy: &AddressCodePolicy,
    request: &StartAddressCodeRequest<'_>,
) -> AuthResult<StartedAddressCode> {
    policy.sign_in_rules.require_address(ContactKind::Email)?;
    let idem_hash = request
        .idempotency_key
        .map(|key| idempotency_hash(request.tenant_id, key))
        .transpose()?;

    let tenant_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM tenant_access WHERE tenant_id = $1)")
            .bind(request.tenant_id)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if !tenant_exists {
        let bucket = invalid_tenant_bucket(request.client_ip);
        take_rate_limit(
            attempts,
            &bucket,
            policy.network_failures,
            None,
            request.now,
            tx,
        )
        .await?;
        return Err(AuthError::InvalidCredentials);
    }

    let place = resolve_mail_place(tx, request.tenant_id, request.place_id).await?;

    let req_bucket = network_request_bucket(request.client_ip);
    take_rate_limit(
        attempts,
        &req_bucket,
        policy.network_requests,
        Some(request.tenant_id),
        request.now,
        tx,
    )
    .await?;

    let email_hash = email_target_hash(request.email);
    if let Some(ref key_hash) = idem_hash
        && let Some(existing) =
            read_start_record(tx, request.tenant_id, key_hash, request.now).await?
    {
        if !ct_eq_str(&existing.target_hash, &email_hash) {
            return Err(AuthError::Conflict(
                "idempotency_key already used for a different address".to_owned(),
            ));
        }
        if existing.delivered {
            return replay_start_record(existing, &email_hash, request.now);
        }
    }

    if policy.people_rules.tells_unknown_address {
        let fail_bucket = network_failure_bucket(UNKNOWN_ADDRESS_FAILURE_AREA, request.client_ip);
        let fail_key = CountKey::recent(&fail_bucket);
        let fail_limit = Limit::from(policy.network_failures);
        if let Taken::Refused { retry_after_secs } = attempts.peek(fail_key, fail_limit).await? {
            note_rate_limited(tx, request.tenant_id, request.now);
            return Err(AuthError::RateLimited {
                retry_after_secs: retry_after_secs.unwrap_or(policy.network_failures.window_secs),
            });
        }
        let active_member: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM contact c
                JOIN person p ON p.id = c.person_id
                JOIN membership m ON m.person_id = p.id AND m.tenant_id = $1
                WHERE c.kind = $2 AND c.value_key = $3
                  AND c.verified_at IS NOT NULL AND c.use = 'sign_in'
                  AND p.status = 'active' AND m.status = 'active'
            )
            "#,
        )
        .bind(request.tenant_id)
        .bind(ContactKind::Email.as_str())
        .bind(request.email.key())
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
        if active_member {
            let _ = attempts.take(fail_key, fail_limit).await?;
            return Err(AuthError::ExistingAccount);
        }
    }

    // Fail fast here. Only a worker sending after commit consumes the limits.
    let send_limits = stranger_email_code_limits(&email_hash, request.client_ip);
    for (bucket, limit_policy) in &send_limits {
        if let Taken::Refused { retry_after_secs } = attempts
            .peek(CountKey::recent(bucket), Limit::from(*limit_policy))
            .await?
        {
            note_rate_limited(tx, request.tenant_id, request.now);
            return Err(AuthError::RateLimited {
                retry_after_secs: retry_after_secs.unwrap_or(limit_policy.window_secs),
            });
        }
    }

    let challenge_id = new_email_challenge_id();
    let expires_at = request
        .now
        .checked_add_signed(EMAIL_CODE_TTL)
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    still_ahead(expires_at, request.now)?;

    // Even without a caller key, copies of one pending mail must compete for the same
    // claim. A fresh start has a fresh challenge, so it never replays an unkeyed request.
    let key_hash = idem_hash.unwrap_or_else(|| hash_code_id(&challenge_id));
    let record = AddressCodeStartRecord {
        challenge_id: challenge_id.clone(),
        target_hash: email_hash.clone(),
        expires_at,
        delivered: false,
    };
    if !upsert_start_record(tx, request.tenant_id, &key_hash, &record, request.now).await? {
        if let Some(existing) =
            read_start_record(tx, request.tenant_id, &key_hash, request.now).await?
        {
            return replay_start_record(existing, &email_hash, request.now);
        }
        return Err(AuthError::Busy);
    }

    let (code, code_hash) = policy.generate_otp(request.tenant_id, &email_hash);
    let contact = Contact::from(request.email.clone());
    let issued = OneTimeCode {
        id_hash: hash_code_id(&challenge_id),
        tenant_id: request.tenant_id,
        person_id: None,
        channel: CodeChannel::Email,
        purpose: CodePurpose::AddressValidation,
        claim: Some(CodeClaim::Address(ClaimedAddress::from(&contact))),
        target_hash: email_hash,
        code_hash,
        attempts_left: CODE_ATTEMPTS,
        expires_at,
    };
    insert_code_in_tx(tx, issued, request.now).await?;

    let entry = AuditEntry::new(
        request.tenant_id,
        ActionCode::from(AuthAuditAction::EmailOtpIssued),
        AuditResult::Done,
        AuditActor::Anonymous,
        request.now,
    );
    record_audit_entry(tx, &entry).await?;

    let pending = PendingAddressCodeMail::from_parts(
        place,
        request.language.clone(),
        request.email,
        code,
        request.client_ip,
    )
    .with_idempotency_delivery(
        request.tenant_id,
        key_hash,
        challenge_id.clone(),
        request.now,
        expires_at,
    );
    Ok(StartedAddressCode {
        challenge_id,
        expires_at,
        expires_in_secs: u64::try_from(EMAIL_CODE_TTL.num_seconds()).unwrap_or(0),
        mail: Some(pending),
    })
}

/// Verify an `address_validation` email code inside the caller's identity transaction.
///
/// Enforces the exact same rules, attempt counts, and error responses as
/// `POST /v1/auth/email-otp/verify`:
/// - Failed guesses decrement `attempts_left` in an independent committed identity transaction on
///   the dedicated side-channel pool and count against the shared `network_failures:email_code`
///   bucket, so rolling back the enclosing project transaction can never restore spent attempts.
/// - On a valid code matching `tenant_id` and `email`, the OTP row in `one_time_codes` is deleted
///   in an independent committed identity transaction (`spend_code_own_tx`) after all checks pass
///   so rolling back the project can never resurrect a consumed OTP and `tx` never holds a row
///   lock on `one_time_codes`. Only the single-use [`AddressProof`] in `one_time_values` and the
///   audit entry participate in `tx`.
///
/// Verifies codes committed by an earlier transaction (either [`start_address_validation`] + commit
/// or `POST /v1/auth/email-otp/start`).
pub async fn verify_address_validation<A: AttemptStore + ?Sized>(
    tx: &mut AuthTx<'_, Identity>,
    attempts: &A,
    policy: &AddressCodePolicy,
    request: &VerifyAddressCodeRequest<'_>,
) -> AuthResult<VerifiedAddressCode> {
    policy.sign_in_rules.require_address(ContactKind::Email)?;

    let fail_bucket = network_failure_bucket(EMAIL_CODE_FAILURE_AREA, request.client_ip);
    let fail_key = CountKey::recent(&fail_bucket);
    let fail_limit = Limit::from(policy.network_failures);
    if let Taken::Refused { retry_after_secs } = attempts.peek(fail_key, fail_limit).await? {
        note_rate_limited(tx, request.tenant_id, request.now);
        return Err(AuthError::RateLimited {
            retry_after_secs: retry_after_secs.unwrap_or(policy.network_failures.window_secs),
        });
    }

    let id_hash = hash_code_id(request.challenge_id);
    // Non-locking pre-check in `tx` skips acquiring a side-channel connection for nonexistent,
    // expired, or exhausted codes without ever taking a row lock on `one_time_codes`.
    let visible_in_tx: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM one_time_codes
            WHERE id_hash = $1 AND channel = $2 AND purpose = $3
              AND expires_at > $4 AND attempts_left > 0
        )
        "#,
    )
    .bind(&id_hash)
    .bind(CodeChannel::Email.as_str())
    .bind(CodePurpose::AddressValidation.as_str())
    .bind(request.now)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if !visible_in_tx {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    }

    // Spend one attempt in an independent committed identity transaction so a project rollback
    // cannot undo failed guesses.
    let Some(stored) = tx
        .try_code_own_tx(
            &id_hash,
            CodeChannel::Email,
            CodePurpose::AddressValidation,
            request.now,
        )
        .await?
    else {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    };

    if !policy.matches_otp(&stored, request.code) {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    }

    let expected_target = email_target_hash(request.email);
    let Some(CodeClaim::Address(claimed)) = stored.claim.as_ref() else {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    };
    if stored.tenant_id != request.tenant_id || !ct_eq_str(&stored.target_hash, &expected_target) {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    }

    // Consume the matched OTP in an independent committed identity transaction AFTER all checks
    // pass so rolling back `tx` can never resurrect the OTP and `tx` never locks `one_time_codes`.
    let spent = tx
        .spend_code_own_tx(
            &id_hash,
            CodeChannel::Email,
            CodePurpose::AddressValidation,
            request.tenant_id,
            request.now,
        )
        .await?;
    if !spent {
        let _ = attempts.take(fail_key, fail_limit).await?;
        return Err(AuthError::InvalidEmailOtp);
    }

    let contact = Contact::try_from(claimed.clone())?;
    let outcome = if find_proved(tx, &contact).await?.is_some() {
        VerifiedAddressCode::ExistingAccount
    } else {
        let proof = AddressProof::new(request.tenant_id, &contact, request.now);
        let token = proof.token().to_owned();
        let proof_expires_at = proof.expires_at();
        let value = into_value(proof)?;
        insert_value_in_tx(tx, value, request.now).await?;
        VerifiedAddressCode::NewAddress {
            address_proof: token,
            proof_expires_at,
        }
    };

    let entry = AuditEntry::new(
        request.tenant_id,
        ActionCode::from(AuthAuditAction::EmailOtpVerified),
        AuditResult::Done,
        AuditActor::Anonymous,
        request.now,
    );
    record_audit_entry(tx, &entry).await?;
    Ok(outcome)
}

/// Exchange the token of a new person for the address they have proved, in the transaction that
/// creates the person.
///
/// Everything else that works once is used up in a transaction of its own, so that a rollback of the
/// project cannot bring it back. Here a rollback brings the proof back together with the reason to
/// use it again: the person was not created. Of two transactions with one token the second waits
/// for the first and is refused when it succeeds.
///
/// ```no_run
/// # use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
/// # use oxi_auth_pg::{AuthDb, store::{create_member, redeem_address_proof}};
/// # async fn sign_up(auth: &AuthDb, pool: sqlx::PgPool, shop: NewMembership, token: &str)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let now = chrono::Utc::now();
/// let mut tx = pool.begin().await?;
/// let member = auth
///     .in_identity(&mut tx, async |module| {
///         let address = redeem_address_proof(module, shop.tenant_id, token, now).await?;
///         let customer = NewPerson {
///             contacts: vec![NewContact::proved(address)],
///             ..NewPerson::default()
///         };
///         create_member(module, customer, shop, now).await
///     })
///     .await?;
/// // The profile of the project goes here.
/// tx.commit().await?;
/// # drop(member);
/// # Ok(())
/// # }
/// ```
pub async fn redeem_address_proof(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token: &str,
    now: DateTime<Utc>,
) -> AuthResult<ProvedContact> {
    let payload: Option<serde_json::Value> = sqlx::query_scalar(
        r#"
        DELETE FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3 AND expires_at > $4
        RETURNING payload
        "#,
    )
    .bind(AddressProof::KIND)
    .bind(AddressProof::id_hash(token))
    .bind(tenant_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    AddressProof::redeem(payload.ok_or(AuthError::AddressNotProved)?)
}

/// Cancel every unfinished code and single-use step of this person in the current transaction.
///
/// Call only after locking the person's row so concurrent redemptions cannot deadlock on
/// `one_time_values` vs `person`.
pub(super) async fn cancel_for_person(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<()> {
    sqlx::query("DELETE FROM one_time_codes WHERE person_id = $1")
        .bind(person_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_values WHERE person_id = $1")
        .bind(person_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

pub(super) async fn upsert_value_in_tx(
    tx: &mut AuthTx<'_, Identity>,
    value: &OneTimeValue,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    still_ahead(value.expires_at, now)?;
    let saved = sqlx::query(
        r#"
        WITH cleaned AS (
            DELETE FROM one_time_values WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM one_time_values old
                WHERE old.expires_at <= LEAST($6, pg_catalog.statement_timestamp())
                  AND (old.kind, old.id_hash) <> ($1, $2)
                ORDER BY old.expires_at LIMIT $7 FOR UPDATE SKIP LOCKED
            ))
        )
        INSERT INTO one_time_values (kind, id_hash, tenant_id, person_id, payload, expires_at)
        VALUES ($1, $2, $3, $4, $5, $8)
        ON CONFLICT (kind, id_hash) DO UPDATE
        SET payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at
        WHERE one_time_values.tenant_id = EXCLUDED.tenant_id
        "#,
    )
    .bind(value.kind)
    .bind(&value.id_hash)
    .bind(value.tenant_id)
    .bind(value.person_id)
    .bind(&value.payload)
    .bind(now)
    .bind(CLEANED_PER_WRITE)
    .bind(value.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if saved.rows_affected() == 0 {
        return Err(AuthError::Conflict(
            "one-time record belongs to another organization".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn spend_code_in_conn(
    conn: &mut PgConnection,
    id_hash: &str,
    channel: CodeChannel,
    purpose: CodePurpose,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let spent = sqlx::query(
        r#"
        DELETE FROM one_time_codes
        WHERE id_hash = $1 AND channel = $2 AND purpose = $3
          AND tenant_id = $4 AND expires_at > $5
        "#,
    )
    .bind(id_hash)
    .bind(channel.as_str())
    .bind(purpose.as_str())
    .bind(tenant_id)
    .bind(now)
    .execute(conn)
    .await
    .map_err(map_pg_err)?;
    Ok(spent.rows_affected() == 1)
}

pub(crate) async fn try_code_in_conn(
    conn: &mut PgConnection,
    id_hash: &str,
    channel: CodeChannel,
    purpose: CodePurpose,
    now: DateTime<Utc>,
) -> AuthResult<Option<OneTimeCode>> {
    let row = sqlx::query(
        r#"
        UPDATE one_time_codes SET attempts_left = attempts_left - 1
        WHERE id_hash = $1 AND channel = $2 AND purpose = $3
          AND expires_at > $4 AND attempts_left > 0
        RETURNING tenant_id, person_id, claim, target_hash, code_hash, attempts_left, expires_at
        "#,
    )
    .bind(id_hash)
    .bind(channel.as_str())
    .bind(purpose.as_str())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let attempts_left: i64 = row.try_get("attempts_left").map_err(map_pg_err)?;
    let person_id: Option<Uuid> = row.try_get("person_id").map_err(map_pg_err)?;
    let claim: Option<serde_json::Value> = row.try_get("claim").map_err(map_pg_err)?;
    Ok(Some(OneTimeCode {
        id_hash: id_hash.to_owned(),
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        person_id,
        channel,
        purpose,
        claim: claim
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        target_hash: row.try_get("target_hash").map_err(map_pg_err)?,
        code_hash: row.try_get("code_hash").map_err(map_pg_err)?,
        attempts_left: u16::try_from(attempts_left).unwrap_or(0),
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
    }))
}

async fn insert_value_in_tx(
    tx: &mut AuthTx<'_, Identity>,
    value: OneTimeValue,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    still_ahead(value.expires_at, now)?;
    sqlx::query(
        r#"
        WITH cleaned AS (
            DELETE FROM one_time_values WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM one_time_values old
                WHERE old.expires_at <= LEAST($6, pg_catalog.statement_timestamp())
                ORDER BY old.expires_at LIMIT $7 FOR UPDATE SKIP LOCKED
            ))
        )
        INSERT INTO one_time_values (kind, id_hash, tenant_id, person_id, payload, expires_at)
        VALUES ($1, $2, $3, $4, $5, $8)
        "#,
    )
    .bind(value.kind)
    .bind(&value.id_hash)
    .bind(value.tenant_id)
    .bind(value.person_id)
    .bind(&value.payload)
    .bind(now)
    .bind(CLEANED_PER_WRITE)
    .bind(value.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn insert_code_in_tx(
    tx: &mut AuthTx<'_, Identity>,
    code: OneTimeCode,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    still_ahead(code.expires_at, now)?;
    let claim = code
        .claim
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| AuthError::Serialization(e.to_string()))?;
    sqlx::query(
        r#"
        WITH cleaned AS (
            DELETE FROM one_time_codes WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM one_time_codes old
                WHERE old.expires_at <= LEAST($10, pg_catalog.statement_timestamp())
                ORDER BY old.expires_at LIMIT $11 FOR UPDATE SKIP LOCKED
            ))
        )
        INSERT INTO one_time_codes (
            id_hash, tenant_id, person_id, channel, purpose,
            target_hash, code_hash, attempts_left, expires_at, claim
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $12)
        "#,
    )
    .bind(&code.id_hash)
    .bind(code.tenant_id)
    .bind(code.person_id)
    .bind(code.channel.as_str())
    .bind(code.purpose.as_str())
    .bind(&code.target_hash)
    .bind(&code.code_hash)
    .bind(i64::from(code.attempts_left))
    .bind(code.expires_at)
    .bind(now)
    .bind(CLEANED_PER_WRITE)
    .bind(claim)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn resolve_mail_place(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    place_id: Option<Uuid>,
) -> AuthResult<MailPlace> {
    let root = MailPlace::root(tenant_id);
    let Some(place_id) = place_id.filter(|id| *id != tenant_id) else {
        return Ok(root);
    };
    let path: Option<Vec<Uuid>> =
        sqlx::query_scalar("SELECT path FROM place WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(place_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let Some(path) = path else {
        return Err(AuthError::NotFound("place not found".to_owned()));
    };
    Ok(path.into_iter().skip(1).fold(root, MailPlace::child))
}

async fn read_start_record(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    key_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<Option<AddressCodeStartRecord>> {
    let payload: Option<serde_json::Value> = sqlx::query_scalar(
        r#"
        SELECT payload FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3 AND expires_at > $4
        "#,
    )
    .bind(ADDRESS_CODE_START_KIND)
    .bind(key_hash)
    .bind(tenant_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    payload
        .map(|value| {
            serde_json::from_value(value).map_err(|e| AuthError::Serialization(e.to_string()))
        })
        .transpose()
}

async fn upsert_start_record(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    key_hash: &str,
    record: &AddressCodeStartRecord,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let payload =
        serde_json::to_value(record).map_err(|e| AuthError::Serialization(e.to_string()))?;
    let claimed: Option<String> = sqlx::query_scalar(
        r#"
        WITH cleaned AS (
            DELETE FROM one_time_values WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM one_time_values old
                WHERE old.expires_at <= LEAST($6, pg_catalog.statement_timestamp())
                  AND NOT (old.kind = $1 AND old.id_hash = $2)
                ORDER BY old.expires_at LIMIT $7 FOR UPDATE SKIP LOCKED
            ))
        )
        INSERT INTO one_time_values AS seen (kind, id_hash, tenant_id, person_id, payload, expires_at)
        VALUES ($1, $2, $3, NULL, $4, $5)
        ON CONFLICT (kind, id_hash) DO UPDATE
        SET tenant_id = EXCLUDED.tenant_id,
            payload = EXCLUDED.payload,
            expires_at = EXCLUDED.expires_at
        WHERE seen.expires_at <= $6
           OR (
               seen.tenant_id = EXCLUDED.tenant_id
               AND NOT COALESCE((seen.payload ->> 'delivered')::boolean, FALSE)
               AND seen.payload ->> 'target_hash' = $8
           )
        RETURNING id_hash
        "#,
    )
    .bind(ADDRESS_CODE_START_KIND)
    .bind(key_hash)
    .bind(tenant_id)
    .bind(&payload)
    .bind(record.expires_at)
    .bind(now)
    .bind(CLEANED_PER_WRITE)
    .bind(&record.target_hash)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(claimed.is_some())
}

fn replay_start_record(
    existing: AddressCodeStartRecord,
    expected_email_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<StartedAddressCode> {
    if !ct_eq_str(&existing.target_hash, expected_email_hash) {
        return Err(AuthError::Conflict(
            "idempotency_key already used for a different address".to_owned(),
        ));
    }
    let remaining_secs = (existing.expires_at - now).num_seconds().max(0);
    Ok(StartedAddressCode {
        challenge_id: existing.challenge_id,
        expires_at: existing.expires_at,
        expires_in_secs: u64::try_from(remaining_secs).unwrap_or(0),
        mail: None,
    })
}

async fn take_rate_limit<A: AttemptStore + ?Sized>(
    attempts: &A,
    bucket: &str,
    policy: RateLimitPolicy,
    tenant_id: Option<Uuid>,
    now: DateTime<Utc>,
    tx: &mut AuthTx<'_, Identity>,
) -> AuthResult<()> {
    match attempts
        .take(CountKey::recent(bucket), Limit::from(policy))
        .await?
    {
        Taken::Allowed { .. } => Ok(()),
        Taken::Refused { retry_after_secs } => {
            if let Some(tenant_id) = tenant_id {
                note_rate_limited(tx, tenant_id, now);
            }
            Err(AuthError::RateLimited {
                retry_after_secs: retry_after_secs.unwrap_or(policy.window_secs),
            })
        }
    }
}

fn note_rate_limited(tx: &mut AuthTx<'_, Identity>, tenant_id: Uuid, now: DateTime<Utc>) {
    let reason = AuditCode::try_from("rate_limited").unwrap_or_else(|_| AuditCode::unreadable());
    tx.note_refusal(
        AuditEntry::new(
            tenant_id,
            ActionCode::from(AuthAuditAction::RateLimited),
            AuditResult::Refused,
            AuditActor::Anonymous,
            now,
        )
        .because(reason),
    );
}

fn still_ahead(expires_at: DateTime<Utc>, now: DateTime<Utc>) -> AuthResult<()> {
    if expires_at > now {
        Ok(())
    } else {
        Err(AuthError::InvalidConfig(
            "one-time state must expire in the future".to_owned(),
        ))
    }
}
