//! Exchanging older-system sessions and serving legacy bridge sessions (`OlderSessionStore`).
//!
//! Both flows share the `session` table and `exchanged_session` fingerprint ledger:
//! - One older token fingerprint opens at most one session.
//! - Exchange refuses anyone requiring a second factor, anyone who signed out/changed password/was
//!   blocked after import (`!Written::is_still_signed_in`), and closes permanently after
//!   `finish-import`.
//! - An idempotent HTTP repeat within 5 minutes returns the same session while its refresh counter
//!   is still `1`. Any later repeat or post-rotation repeat is refused without closing the live
//!   session.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::audit::{ActionCode, AuditActor, AuditEntry, AuditResult, AuthAuditAction};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::import::Written;
use oxi_auth_core::older_session::{
    BridgeOpenOutcome, BridgeRenewOutcome, EXCHANGE_REPEAT_WINDOW_SECS, EXCHANGED_METHOD,
    ExchangeOlderSession, ExchangeOutcome, ExchangeRefusal, ExchangedSession, OpenBridgeSession,
    RenewBridgeSession,
};
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::OlderSessionStore;
use oxi_auth_core::refresh::{RefreshRefusal, RefreshRow, StoredRefresh};
use oxi_auth_core::secret::{SecretBytes, ct_eq_str};
use oxi_auth_core::session::{LiveSession, NewSession};
use oxi_auth_core::{AuthError, AuthResult, OsEntropy};
use sqlx::Row;
use sqlx::types::Json;
use uuid::Uuid;

use super::audit::record_audit_entry;
use super::factors::WAYS_OF;
use super::sessions::{
    Standing, admit, find_live_session, open_session_with_auth_time, place_is_open, revoke_session,
};
use super::{PgAuthStore, counter, member_of};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

const MAX_FINGERPRINT_LEN: usize = 256;

impl OlderSessionStore for PgAuthStore {
    async fn exchange_older_session(
        &self,
        request: ExchangeOlderSession,
    ) -> AuthResult<ExchangeOutcome> {
        let mut tx = self.db.identity_write().await?;
        let outcome = exchange_older_session(&mut tx, &request).await;
        tx.finish(outcome).await
    }

    async fn open_bridge_session(
        &self,
        request: OpenBridgeSession,
    ) -> AuthResult<BridgeOpenOutcome> {
        let mut tx = self.db.identity_write().await?;
        let outcome = open_bridge_session(&mut tx, &request).await;
        tx.finish(outcome).await
    }

    async fn check_bridge_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<LiveSession>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let live = check_bridge_session(&mut tx, tenant_id, session_id, now).await?;
        tx.commit().await?;
        Ok(live)
    }

    async fn renew_bridge_session(
        &self,
        request: RenewBridgeSession,
    ) -> AuthResult<BridgeRenewOutcome> {
        let mut tx = self.db.identity_write().await?;
        let outcome = renew_bridge_session(&mut tx, &request).await;
        tx.finish(outcome).await
    }

    async fn close_bridge_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let closed = close_bridge_session(&mut tx, session_id, reason, now).await;
        tx.finish(closed).await
    }

    async fn clean_exchanged_sessions(&self, now: DateTime<Utc>) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let deleted = clean_exchanged_sessions(&mut tx, now).await;
        tx.finish(deleted).await
    }
}

/// Exchange a verified older token for a native session inside an identity transaction.
pub async fn exchange_older_session(
    tx: &mut AuthTx<'_, Identity>,
    request: &ExchangeOlderSession,
) -> AuthResult<ExchangeOutcome> {
    let fingerprint = request.older.fingerprint.as_str();
    if fingerprint.is_empty() || fingerprint.len() > MAX_FINGERPRINT_LEN {
        return Ok(ExchangeOutcome::Refused(ExchangeRefusal::Expired));
    }
    lock_fingerprint(tx, fingerprint).await?;
    let now = request.clock.now().trunc_subsecs(6);
    if request.older.expires_at <= now {
        return Ok(ExchangeOutcome::Refused(ExchangeRefusal::Expired));
    }

    if let Some(existing) = find_exchanged(tx, fingerprint).await? {
        return repeat_exchange(tx, request, &existing, now).await;
    }
    let member = match eligible_for_exchange(
        tx,
        request.tenant_id,
        request.place_id,
        request.older.person_id,
    )
    .await?
    {
        Ok(member) => member,
        Err(refusal) => return Ok(ExchangeOutcome::Refused(refusal)),
    };

    let auth_time = request.older.authenticated_at.min(now).trunc_subsecs(6);
    let session_id = Uuid::now_v7();
    let refresh = RefreshRow::open(session_id, request.origin.clone(), &OsEntropy, now)?;
    let refresh_token = refresh.issue(&request.keys)?;
    let methods = vec![EXCHANGED_METHOD.to_owned()];

    open_session_with_auth_time(
        tx,
        &NewSession {
            tenant_id: request.tenant_id,
            place_id: request.place_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            refresh,
            client_id: request.client_id.clone(),
            client: request.client,
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: methods.clone(),
            device_name: None,
            sender_binding_hash: request.sender_binding_hash.clone(),
            dpop_jkt: request.dpop_jkt.clone(),
            new_device: None,
            now,
            idle_ttl: request.idle_ttl,
            lifetime: request.lifetime,
        },
        auth_time,
    )
    .await?;

    insert_exchanged(
        tx,
        fingerprint,
        request.tenant_id,
        member.person_id,
        session_id,
        now,
        request.older.expires_at.trunc_subsecs(6),
    )
    .await?;
    record_exchange_audit(tx, request.tenant_id, member.person_id, session_id, now).await?;

    Ok(ExchangeOutcome::Exchanged(Box::new(ExchangedSession {
        session_id,
        place_id: request.place_id,
        client_id: request.client_id.clone(),
        methods,
        authenticated_at: auth_time,
        member,
        refresh_token,
        repeated: false,
    })))
}

/// Legacy bridge (call 1 of 4): open at most one session per verified older-token fingerprint.
pub async fn open_bridge_session(
    tx: &mut AuthTx<'_, Identity>,
    request: &OpenBridgeSession,
) -> AuthResult<BridgeOpenOutcome> {
    let fingerprint = request.older.fingerprint.as_str();
    let now = request.now.trunc_subsecs(6);
    if fingerprint.is_empty()
        || fingerprint.len() > MAX_FINGERPRINT_LEN
        || request.older.expires_at <= now
    {
        return Ok(BridgeOpenOutcome::Refused(ExchangeRefusal::Expired));
    }
    lock_fingerprint(tx, fingerprint).await?;

    if let Some(existing) = find_exchanged(tx, fingerprint).await? {
        if existing.tenant_id != request.tenant_id || existing.person_id != request.older.person_id
        {
            return Ok(BridgeOpenOutcome::Refused(
                ExchangeRefusal::AlreadyExchanged,
            ));
        }
        let Some(session_id) = existing.session_id else {
            return Ok(BridgeOpenOutcome::Refused(
                ExchangeRefusal::AlreadyExchanged,
            ));
        };
        // The bridge opens app sessions and presents neither a BFF nor a DPoP proof.
        let bridge_matches: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM session
                WHERE id = $1 AND origin = $2 AND place_id = $3
                  AND client_id = $4 AND platform = $5
                  AND sender_binding_hash IS NULL
            )
            "#,
        )
        .bind(session_id)
        .bind(&request.origin)
        .bind(request.place_id)
        .bind(&request.client_id)
        .bind(ClientKind::App.as_str())
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
        if !bridge_matches {
            return Ok(BridgeOpenOutcome::Refused(
                ExchangeRefusal::AlreadyExchanged,
            ));
        }
        if let Err(refusal) = eligible_for_exchange(
            tx,
            request.tenant_id,
            request.place_id,
            request.older.person_id,
        )
        .await?
        {
            return Ok(BridgeOpenOutcome::Refused(refusal));
        }
        // A refresh can add a DPoP binding, so check it on the session we return.
        let Some(live) = find_live_session(tx, request.tenant_id, session_id, now)
            .await?
            .filter(|session| session.dpop_jkt.is_none())
        else {
            return Ok(BridgeOpenOutcome::Refused(
                ExchangeRefusal::AlreadyExchanged,
            ));
        };
        return Ok(BridgeOpenOutcome::Existing(Box::new(live)));
    }
    let member = match eligible_for_exchange(
        tx,
        request.tenant_id,
        request.place_id,
        request.older.person_id,
    )
    .await?
    {
        Ok(member) => member,
        Err(refusal) => return Ok(BridgeOpenOutcome::Refused(refusal)),
    };

    let auth_time = request.older.authenticated_at.min(now).trunc_subsecs(6);
    let session_id = Uuid::now_v7();
    let refresh = RefreshRow::open(session_id, request.origin.clone(), &OsEntropy, now)?;
    open_session_with_auth_time(
        tx,
        &NewSession {
            tenant_id: request.tenant_id,
            place_id: request.place_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            refresh,
            client_id: request.client_id.clone(),
            client: ClientKind::App,
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: vec![EXCHANGED_METHOD.to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            now,
            idle_ttl: request.idle_ttl,
            lifetime: request.lifetime,
        },
        auth_time,
    )
    .await?;

    insert_exchanged(
        tx,
        fingerprint,
        request.tenant_id,
        member.person_id,
        session_id,
        now,
        request.older.expires_at.trunc_subsecs(6),
    )
    .await?;
    record_exchange_audit(tx, request.tenant_id, member.person_id, session_id, now).await?;

    let live = find_live_session(tx, request.tenant_id, session_id, now)
        .await?
        .ok_or(AuthError::InvalidSession)?;
    Ok(BridgeOpenOutcome::Opened(Box::new(live)))
}

/// Legacy bridge (call 2 of 4): check whether a session is live using the shared liveness query.
pub async fn check_bridge_session<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Option<LiveSession>> {
    find_live_session(tx, tenant_id, session_id, now).await
}

/// Legacy bridge (call 3 of 4): prolong a live session without issuing a native refresh token,
/// applying the same site, expiry, liveness, and screen-lock rules as `refresh_session`.
pub async fn renew_bridge_session(
    tx: &mut AuthTx<'_, Identity>,
    request: &RenewBridgeSession,
) -> AuthResult<BridgeRenewOutcome> {
    let now = request.now.trunc_subsecs(6);
    let row = sqlx::query(
        r#"
        SELECT id, tenant_id, place_id, person_id, person_epoch, membership_epoch, origin,
               idle_expires_at, expires_at, locked_at IS NOT NULL AS locked,
               revoked_at IS NOT NULL AS closed
        FROM session WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(request.session_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::Unknown));
    };
    let tenant_id: Uuid = row.try_get("tenant_id").map_err(map_pg_err)?;
    if tenant_id != request.tenant_id {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::Unknown));
    }
    let origin: String = row.try_get("origin").map_err(map_pg_err)?;
    if origin != request.origin {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::OtherSite));
    }
    let closed: bool = row.try_get("closed").map_err(map_pg_err)?;
    if closed {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::Closed));
    }
    let idle_expires_at: DateTime<Utc> = row.try_get("idle_expires_at").map_err(map_pg_err)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_pg_err)?;
    if now >= idle_expires_at || now >= expires_at {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::Expired));
    }
    let standing = Standing {
        tenant_id,
        place_id: row.try_get("place_id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        person_epoch: counter(&row, "person_epoch")?,
        membership_epoch: counter(&row, "membership_epoch")?,
    };
    if admit(tx, &standing).await?.is_none() {
        return Ok(BridgeRenewOutcome::Refused(RefreshRefusal::NotLive));
    }
    let locked: bool = row.try_get("locked").map_err(map_pg_err)?;
    if locked {
        return Err(AuthError::SessionLocked);
    }

    if request.idle_ttl <= chrono::TimeDelta::zero() {
        return Err(AuthError::InvalidConfig(
            "session idle lifetime must be positive".to_owned(),
        ));
    }
    let next_idle_expires_at = now.checked_add_signed(request.idle_ttl).ok_or_else(|| {
        AuthError::InvalidConfig("session idle expiration overflows timestamp range".to_owned())
    })?;

    sqlx::query(
        r#"
        UPDATE session
        SET refresh_counter = refresh_counter + 1, rotated_at = $2, last_seen_at = $2,
            idle_expires_at = LEAST($3, expires_at)
        WHERE id = $1
        "#,
    )
    .bind(request.session_id)
    .bind(now)
    .bind(next_idle_expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let live = find_live_session(tx, request.tenant_id, request.session_id, now)
        .await?
        .ok_or(AuthError::InvalidSession)?;
    Ok(BridgeRenewOutcome::Renewed(Box::new(live)))
}

/// Legacy bridge (call 4 of 4): close a session on the project's request.
pub async fn close_bridge_session(
    tx: &mut AuthTx<'_, Tenant>,
    session_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    revoke_session(tx, None, session_id, reason, now).await
}

/// Delete expired `exchanged_session` rows whose older tokens have passed `old_expires_at`.
pub async fn clean_exchanged_sessions(
    tx: &mut AuthTx<'_, Identity>,
    now: DateTime<Utc>,
) -> AuthResult<u64> {
    let deleted = sqlx::query("DELETE FROM exchanged_session WHERE old_expires_at <= $1")
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(deleted.rows_affected())
}

struct ExchangedRow {
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Option<Uuid>,
    exchanged_at: DateTime<Utc>,
}

async fn find_exchanged(
    tx: &mut AuthTx<'_, Identity>,
    fingerprint: &str,
) -> AuthResult<Option<ExchangedRow>> {
    let row = sqlx::query(
        r#"
        SELECT tenant_id, person_id, session_id, exchanged_at
        FROM exchanged_session
        WHERE fingerprint = $1
        "#,
    )
    .bind(fingerprint)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    row.map(|row| {
        Ok(ExchangedRow {
            tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
            person_id: row.try_get("person_id").map_err(map_pg_err)?,
            session_id: row.try_get("session_id").map_err(map_pg_err)?,
            exchanged_at: row.try_get("exchanged_at").map_err(map_pg_err)?,
        })
    })
    .transpose()
}

/// Handle a repeated exchange for a fingerprint that already opened a session.
/// Never modifies or closes the existing session row on refusal.
async fn repeat_exchange(
    tx: &mut AuthTx<'_, Identity>,
    request: &ExchangeOlderSession,
    existing: &ExchangedRow,
    now: DateTime<Utc>,
) -> AuthResult<ExchangeOutcome> {
    let refused = |reason| Ok(ExchangeOutcome::Refused(reason));
    if existing.tenant_id != request.tenant_id || existing.person_id != request.older.person_id {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }
    let Some(session_id) = existing.session_id else {
        return refused(ExchangeRefusal::AlreadyExchanged);
    };
    let window_end = existing.exchanged_at + Duration::seconds(EXCHANGE_REPEAT_WINDOW_SECS);
    if now > window_end {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }

    let row = sqlx::query(
        r#"
        SELECT id, tenant_id, place_id, person_id, client_id, methods, authenticated_at,
               person_epoch, membership_epoch, origin, sender_binding_hash, dpop_jkt, refresh_salt,
               refresh_counter, refresh_retries, rotated_at, idle_expires_at, expires_at,
               locked_at IS NOT NULL AS locked, revoked_at IS NOT NULL AS closed
        FROM session
        WHERE id = $1 AND client_id = $2 AND platform = $3
        FOR SHARE
        "#,
    )
    .bind(session_id)
    .bind(&request.client_id)
    .bind(request.client.as_str())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return refused(ExchangeRefusal::AlreadyExchanged);
    };

    let counter_val: i64 = row.try_get("refresh_counter").map_err(map_pg_err)?;
    let closed: bool = row.try_get("closed").map_err(map_pg_err)?;
    let locked: bool = row.try_get("locked").map_err(map_pg_err)?;
    if counter_val != 1 || closed || locked {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }
    let origin: String = row.try_get("origin").map_err(map_pg_err)?;
    if origin != request.origin {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }
    let stored_sender: Option<String> = row.try_get("sender_binding_hash").map_err(map_pg_err)?;
    let sender_ok = match (&stored_sender, &request.sender_binding_hash) {
        (None, None) => true,
        (Some(a), Some(b)) => ct_eq_str(a, b),
        _ => false,
    };
    let bound_jkt: Option<String> = row.try_get("dpop_jkt").map_err(map_pg_err)?;
    if !sender_ok || bound_jkt != request.dpop_jkt {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }
    let idle_expires_at: DateTime<Utc> = row.try_get("idle_expires_at").map_err(map_pg_err)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_pg_err)?;
    if now >= idle_expires_at || now >= expires_at {
        return refused(ExchangeRefusal::Expired);
    }

    let place_id: Uuid = row.try_get("place_id").map_err(map_pg_err)?;
    if place_id != request.place_id {
        return refused(ExchangeRefusal::AlreadyExchanged);
    }
    let member =
        match eligible_for_exchange(tx, request.tenant_id, place_id, request.older.person_id)
            .await?
        {
            Ok(member) => member,
            Err(reason) => return refused(reason),
        };
    let person_epoch = counter(&row, "person_epoch")?;
    let membership_epoch = counter(&row, "membership_epoch")?;
    if member.person_epoch != person_epoch || member.session_epoch != membership_epoch {
        return refused(ExchangeRefusal::NotLive);
    }

    let salt: Vec<u8> = row.try_get("refresh_salt").map_err(map_pg_err)?;
    let refresh = RefreshRow::from_stored(StoredRefresh {
        session_id,
        origin,
        salt: SecretBytes::new(salt),
        counter: counter_val,
        retries: row.try_get("refresh_retries").map_err(map_pg_err)?,
        rotated_at: row.try_get("rotated_at").map_err(map_pg_err)?,
        closed,
    })?;
    // If the refresh signing key rotated between the first answer and this repeat, `issue` signs
    // with the new active key; both tokens verify against the ring for counter = 1.
    let refresh_token = refresh.issue(&request.keys)?;

    Ok(ExchangeOutcome::Exchanged(Box::new(ExchangedSession {
        session_id,
        place_id,
        client_id: row.try_get("client_id").map_err(map_pg_err)?,
        methods: row.try_get("methods").map_err(map_pg_err)?,
        authenticated_at: row.try_get("authenticated_at").map_err(map_pg_err)?,
        member,
        refresh_token,
        repeated: true,
    })))
}

/// Checks every gate required to open or repeat an exchanged session:
/// 1. `imported_person` still exists (`finish-import` has not closed the move).
/// 2. Place and membership are active.
/// 3. `Written::is_still_signed_in(member.person_epoch)` holds (no sign-out everywhere, password
///    change, or block since the import).
/// 4. No second factor is required or enrolled (`requires_second_factor`, `totp_active`, or live
///    `passkey`).
async fn eligible_for_exchange(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    place_id: Uuid,
    person_id: Uuid,
) -> AuthResult<Result<Member, ExchangeRefusal>> {
    let written: Option<Json<Written>> =
        sqlx::query_scalar("SELECT written FROM imported_person WHERE person_id = $1")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let Some(Json(written)) = written else {
        return Ok(Err(ExchangeRefusal::ImportFinished));
    };
    if !place_is_open(tx, tenant_id, place_id).await? {
        return Ok(Err(ExchangeRefusal::NotLive));
    }
    let Some(member) = member_of(tx, tenant_id, person_id).await? else {
        return Ok(Err(ExchangeRefusal::NotLive));
    };
    if !member.is_active() {
        return Ok(Err(ExchangeRefusal::NotLive));
    }
    if !written.is_still_signed_in(member.person_epoch) {
        return Ok(Err(ExchangeRefusal::SignedOutSince));
    }
    let factors = sqlx::query(WAYS_OF)
        .bind(tenant_id)
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let Some(row) = factors else {
        return Ok(Err(ExchangeRefusal::NotLive));
    };
    let totp: bool = row.try_get("totp").map_err(map_pg_err)?;
    let passkey: bool = row.try_get("passkey").map_err(map_pg_err)?;
    let required: bool = row.try_get("second_step_required").map_err(map_pg_err)?;
    if totp || passkey || required {
        return Ok(Err(ExchangeRefusal::SecondFactorRequired));
    }
    Ok(Ok(member))
}

async fn insert_exchanged(
    tx: &mut AuthTx<'_, Identity>,
    fingerprint: &str,
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Uuid,
    exchanged_at: DateTime<Utc>,
    old_expires_at: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO exchanged_session
            (fingerprint, tenant_id, person_id, session_id, exchanged_at, old_expires_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(fingerprint)
    .bind(tenant_id)
    .bind(person_id)
    .bind(session_id)
    .bind(exchanged_at)
    .bind(old_expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn record_exchange_audit(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let entry = AuditEntry::new(
        tenant_id,
        ActionCode::from(AuthAuditAction::SessionExchanged),
        AuditResult::Done,
        AuditActor::Person { person: person_id },
        now,
    )
    .in_session(Some(session_id));
    record_audit_entry(tx, &entry).await
}

/// Serialize concurrent exchanges or bridge opens for the same older-token fingerprint.
async fn lock_fingerprint(tx: &mut AuthTx<'_, Identity>, fingerprint: &str) -> AuthResult<()> {
    sqlx::query(
        r#"
        SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            pg_catalog.format('oxi-auth.older_session.%s.%s', current_schema(), $1::text),
            0
        ))
        "#,
    )
    .bind(fingerprint)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}
