//! Sessions (`SessionStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction,
};
use oxi_auth_core::dpop::ConfirmationClaim;
use oxi_auth_core::dto::MAX_EXPORT_ITEMS;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::SessionStore;
use oxi_auth_core::refresh::{
    RefreshDecision, RefreshRefusal, RefreshRow, RefreshTheftReason, StoredRefresh,
};
use oxi_auth_core::screen_pin::{MAX_WRONG_PINS, PinProof};
use oxi_auth_core::secret::{SecretBytes, ct_eq_str};
use oxi_auth_core::session::{
    ActiveSessionSummary, LiveSession, NewSession, OwnSession, Presented, RefreshAttempt,
    RefreshOutcome, RenewedSession, UnlockOutcome, has_second_factor, validate_device_name,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Row};
use uuid::Uuid;

use super::audit::record_audit_entry;
use super::letters::Warning;
use super::trusted_places::{active_networks_of, touch_trusted_computer};
use super::{PgAuthStore, counter, member_of, sign_out_everywhere};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// More than one sign-in adds, so the table does not grow without a separate cleaner.
const CLEANED_PER_SIGN_IN: i64 = 2;
/// Nobody reads a longer list.
const MOST_LISTED: i64 = 200;

impl SessionStore for PgAuthStore {
    async fn open_session(&self, session: NewSession) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = open_session(&mut tx, &session).await;
        tx.finish(result).await
    }

    async fn check_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<LiveSession>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let live = find_live_session(&mut tx, tenant_id, session_id, now).await?;
        tx.commit().await?;
        Ok(live)
    }

    async fn check_browser_session_at(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        origin: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<LiveSession>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let live =
            find_live_session_scoped(&mut tx, tenant_id, session_id, now, Some(origin)).await?;
        tx.commit().await?;
        Ok(live)
    }

    async fn refresh_session(&self, attempt: RefreshAttempt) -> AuthResult<RefreshOutcome> {
        // Verify HMAC and origin on a read-only snapshot before opening a write transaction or
        // taking FOR UPDATE, so forged tokens with a stolen session_id never contend for row locks.
        let mut read_tx = self.db.identity_read().await?;
        let precheck = precheck_refresh(&mut read_tx, &attempt).await;
        if let Some(refusal) = read_tx.finish(precheck).await? {
            return Ok(RefreshOutcome::Refused(refusal));
        }

        let mut tx = self.db.identity_write().await?;
        let result = refresh_session(&mut tx, &attempt).await;
        // A theft is an answer and not an error, so closing the session is committed as well.
        tx.finish(result).await
    }

    async fn identify(&self, attempt: &RefreshAttempt) -> AuthResult<Option<Presented>> {
        let mut tx = self.db.identity_read().await?;
        let found = match find_session(&mut tx, attempt.token.session_id(), "").await? {
            Some(session) => {
                let now = attempt.clock.now();
                let verdict = judge(&mut tx, &session, attempt, now).await?;
                matches!(verdict, Verdict::Renew { .. }).then_some(Presented {
                    session_id: session.id,
                    tenant_id: session.standing.tenant_id,
                    person_id: session.standing.person_id,
                    locked: session.locked,
                })
            }
            None => None,
        };
        tx.commit().await?;
        Ok(found)
    }

    async fn lock_screen(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let result = lock_screen(&mut tx, tenant_id, person_id, session_id, now).await;
        tx.finish(result).await
    }

    async fn unlock_screen_with_proof(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        person_id: Uuid,
        proof: PinProof,
    ) -> AuthResult<UnlockOutcome> {
        if proof.session_id() != session_id || proof.person_id() != person_id {
            return Ok(UnlockOutcome::PinChanged);
        }
        let mut tx = self.db.identity_write().await?;
        let result =
            unlock_screen_with_proof(&mut tx, tenant_id, session_id, person_id, proof).await;
        tx.finish(result).await
    }

    async fn sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<OwnSession>> {
        let mut tx = self.db.identity_read().await?;
        // The same conditions as in `check_session`: what does not work any more is not shown.
        let rows = sqlx::query(
            r#"
            SELECT s.id, s.tenant_id, s.place_id, l.name AS place_name, s.origin, s.platform,
                   s.device_name, s.authenticated_at, s.last_seen_at,
                   LEAST(s.idle_expires_at, s.expires_at) AS expires_at,
                   s.locked_at IS NOT NULL AS locked
            FROM session s
            JOIN person p ON p.id = s.person_id
            JOIN membership m ON m.tenant_id = s.tenant_id AND m.id = s.membership_id
            JOIN place l ON l.tenant_id = s.tenant_id AND l.id = s.place_id
            WHERE s.person_id = $1
              AND s.revoked_at IS NULL AND s.idle_expires_at > $2 AND s.expires_at > $2
              AND p.status = 'active' AND s.person_epoch = p.security_epoch
              AND m.status = 'active' AND s.membership_epoch = m.session_epoch
              AND NOT EXISTS (
                  SELECT FROM unnest(l.path) AS step (id) JOIN place up ON up.id = step.id
                  WHERE up.status <> 'active'
              )
            ORDER BY s.last_seen_at DESC, s.id DESC
            LIMIT $3
            "#,
        )
        .bind(person_id)
        .bind(now)
        .bind(MOST_LISTED)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_own).collect()
    }

    async fn revoke_own_session(
        &self,
        person_id: Uuid,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<Uuid>> {
        let mut tx = self.db.identity_write().await?;
        let result = revoke_own_session(&mut tx, person_id, session_id, reason, now).await;
        tx.finish(result).await
    }

    async fn revoke_session(
        &self,
        tenant_id: Uuid,
        owner: Option<Uuid>,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = revoke_session(&mut tx, owner, session_id, reason, now).await;
        tx.finish(result).await
    }

    async fn revoke_sessions_of(
        &self,
        person_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let result = revoke_sessions_of(&mut tx, person_id, reason, now).await;
        tx.finish(result).await
    }

    async fn list_active_sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ActiveSessionSummary>> {
        let limit = i64::try_from(MAX_EXPORT_ITEMS)
            .map_err(|_| AuthError::InvalidConfig("export limit overflow".to_owned()))?;
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            SELECT s.id, s.tenant_id, s.place_id, s.client_id, s.origin, s.platform, s.methods,
                   s.authenticated_at, s.last_seen_at, s.idle_expires_at, s.expires_at, s.locked_at
            FROM session s
            JOIN person p ON p.id = s.person_id
            JOIN membership m ON m.tenant_id = s.tenant_id AND m.id = s.membership_id
            JOIN place l ON l.tenant_id = s.tenant_id AND l.id = s.place_id
            WHERE s.person_id = $1
              AND s.revoked_at IS NULL AND s.idle_expires_at > $2 AND s.expires_at > $2
              AND p.status = 'active' AND s.person_epoch = p.security_epoch
              AND m.status = 'active' AND s.membership_epoch = m.session_epoch
              AND NOT EXISTS (
                  SELECT FROM unnest(l.path) AS step (id) JOIN place up ON up.id = step.id
                  WHERE up.status <> 'active'
              )
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT $3
            "#,
        )
        .bind(person_id)
        .bind(now)
        .bind(limit)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                Ok(ActiveSessionSummary {
                    id: row.try_get("id").map_err(map_pg_err)?,
                    tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                    place_id: row.try_get("place_id").map_err(map_pg_err)?,
                    client_id: row.try_get("client_id").map_err(map_pg_err)?,
                    origin: row.try_get("origin").map_err(map_pg_err)?,
                    platform: row.try_get("platform").map_err(map_pg_err)?,
                    methods: row.try_get("methods").map_err(map_pg_err)?,
                    authenticated_at: row.try_get("authenticated_at").map_err(map_pg_err)?,
                    last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
                    idle_expires_at: row.try_get("idle_expires_at").map_err(map_pg_err)?,
                    expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
                    locked_at: row.try_get("locked_at").map_err(map_pg_err)?,
                })
            })
            .collect()
    }

    async fn health_check(&self) -> AuthResult<()> {
        self.verify_readiness().await
    }
}

/// Shared SQL condition defining a live session for `session s`, `person p`, `membership m`,
/// and `place l` at time `$3`. Reused by `check_session` and older-session bridge queries so
/// liveness rules never drift apart.
macro_rules! live_session_condition {
    () => {
        "s.revoked_at IS NULL AND s.idle_expires_at > $3 AND s.expires_at > $3 \
         AND p.status = 'active' AND s.person_epoch = p.security_epoch \
         AND m.status = 'active' AND s.membership_epoch = m.session_epoch \
         AND NOT EXISTS ( \
             SELECT FROM unnest(l.path) AS step (id) JOIN place up ON up.id = step.id \
             WHERE up.status <> 'active' \
         )"
    };
}

/// Read one live session inside either a tenant or identity transaction.
pub(super) async fn find_live_session<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Option<LiveSession>> {
    find_live_session_scoped(tx, tenant_id, session_id, now, None).await
}

async fn find_live_session_scoped<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
    browser_origin: Option<&str>,
) -> AuthResult<Option<LiveSession>> {
    // `unnest` and not `up.id = ANY (l.path)`: on a general plan the latter reads every place
    // of the organization.
    let row = sqlx::query(concat!(
        r#"
        SELECT s.id, s.tenant_id, s.place_id, s.membership_id, s.person_id, s.client_id,
               s.methods, s.authenticated_at, s.second_factor_at, s.confirmed_at, s.locked_at,
               s.dpop_jkt, s.idle_expires_at, s.expires_at,
               m.version AS membership_version, a.version AS access_version
        FROM session s
        JOIN person p ON p.id = s.person_id
        JOIN membership m ON m.tenant_id = s.tenant_id AND m.id = s.membership_id
        JOIN tenant_access a ON a.tenant_id = s.tenant_id
        JOIN place l ON l.tenant_id = s.tenant_id AND l.id = s.place_id
        WHERE s.tenant_id = $1 AND s.id = $2
          AND ($4::text IS NULL OR (s.origin = $4 AND s.platform = 'browser'))
          AND "#,
        live_session_condition!(),
    ))
    .bind(tenant_id)
    .bind(session_id)
    .bind(now)
    .bind(browser_origin)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(decode_live).transpose()
}

/// Open a session. The person or the membership may have changed since the sign-in was checked:
/// then it is refused with [`AuthError::InvalidSession`].
pub async fn open_session(tx: &mut AuthTx<'_, Identity>, session: &NewSession) -> AuthResult<()> {
    open_session_with_auth_time(tx, session, session.now).await
}

/// Open a session while preserving an earlier authentication time (and matching `confirmed_at`,
/// so exchanging an old session never grants fresh step-up credit).
pub(super) async fn open_session_with_auth_time(
    tx: &mut AuthTx<'_, Identity>,
    session: &NewSession,
    authenticated_at: DateTime<Utc>,
) -> AuthResult<()> {
    if session.idle_ttl <= chrono::TimeDelta::zero()
        || session.lifetime <= chrono::TimeDelta::zero()
    {
        return Err(AuthError::InvalidConfig(
            "session lifetime must be positive".to_owned(),
        ));
    }
    let device_name = validate_device_name(session.device_name.as_deref())?;
    if let Some(jkt) = &session.dpop_jkt {
        ConfirmationClaim { jkt: jkt.clone() }
            .validate()
            .map_err(|_| AuthError::InvalidDpopProof)?;
    }
    let idle_expires_at = session
        .now
        .checked_add_signed(session.idle_ttl.min(session.lifetime))
        .ok_or_else(|| {
            AuthError::InvalidConfig("session idle expiration overflows timestamp range".to_owned())
        })?;
    let expires_at = session
        .now
        .checked_add_signed(session.lifetime)
        .ok_or_else(|| {
            AuthError::InvalidConfig("session expiration overflows timestamp range".to_owned())
        })?;
    // Hold the person row BEFORE admitting or inserting into `session` so concurrent
    // `erase_profile` (`FOR NO KEY UPDATE`) strictly serializes with session creation and cannot
    // leave behind an orphaned session or `first_signed_in_at` after its sweep. Take `FOR NO KEY
    // UPDATE` only when `first_signed_in_at` is still `NULL` so concurrent repeat logins share
    // `FOR SHARE` without ever upgrading locks.
    let needs_first_stamp: Option<bool> =
        sqlx::query_scalar("SELECT first_signed_in_at IS NULL FROM person WHERE id = $1")
            .bind(session.person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let Some(needs_first_stamp) = needs_first_stamp else {
        return Err(AuthError::InvalidSession);
    };
    let lock_sql = if needs_first_stamp {
        "SELECT status, first_signed_in_at IS NULL FROM person WHERE id = $1 FOR NO KEY UPDATE"
    } else {
        "SELECT status, first_signed_in_at IS NULL FROM person WHERE id = $1 FOR SHARE"
    };
    let person_state: Option<(String, bool)> = sqlx::query_as(lock_sql)
        .bind(session.person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let Some((person_status, still_first)) = person_state else {
        return Err(AuthError::InvalidSession);
    };
    if !matches!(person_status.as_str(), "active" | "blocked") {
        return Err(AuthError::InvalidSession);
    }
    admit(
        tx,
        &Standing {
            tenant_id: session.tenant_id,
            place_id: session.place_id,
            person_id: session.person_id,
            person_epoch: session.person_epoch,
            membership_epoch: session.membership_epoch,
        },
    )
    .await?
    .ok_or(AuthError::InvalidSession)?;
    let refresh = session.refresh.stored();
    sqlx::query(
        r#"
        WITH cleaned AS (
            DELETE FROM session WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM session old
                WHERE old.expires_at <= LEAST($11, pg_catalog.statement_timestamp())
                ORDER BY old.expires_at LIMIT $19 FOR UPDATE SKIP LOCKED
            ))
        )
        INSERT INTO session (
            id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
            person_epoch, membership_epoch, methods, authenticated_at, second_factor_at,
            confirmed_at, sender_binding_hash, refresh_salt, refresh_counter, refresh_retries,
            rotated_at, created_at, last_seen_at, idle_expires_at, expires_at, device_name, dpop_jkt
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $12, $22, $13, $22, $14, $15, $16, $17,
                $18, $11, $11, $20, $21, $23, $24)
        "#,
    )
    .bind(refresh.session_id)
    .bind(session.tenant_id)
    .bind(session.place_id)
    .bind(session.membership_id)
    .bind(session.person_id)
    .bind(&refresh.origin)
    .bind(session.client.as_str())
    .bind(&session.client_id)
    .bind(epoch(session.person_epoch)?)
    .bind(epoch(session.membership_epoch)?)
    .bind(session.now)
    .bind(&session.methods)
    .bind(has_second_factor(&session.methods).then_some(authenticated_at))
    .bind(&session.sender_binding_hash)
    .bind(refresh.salt.expose_secret())
    .bind(refresh.counter)
    .bind(refresh.retries)
    .bind(refresh.rotated_at)
    .bind(CLEANED_PER_SIGN_IN)
    .bind(idle_expires_at)
    .bind(expires_at)
    .bind(authenticated_at)
    .bind(device_name)
    .bind(&session.dpop_jkt)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let signed_in_before = if still_first {
        remember_first_sign_in(tx, session).await?
    } else {
        true
    };
    match &session.new_device {
        Some(device) if signed_in_before => {
            let occasion = Occasion::at(session.now)
                .of_place(session.tenant_id, session.place_id)
                .on_site(&refresh.origin)
                .from_device(device.clone());
            Warning::about(SecurityEvent::NewDevice)
                .write(tx, session.person_id, &occasion)
                .await
        }
        _ => Ok(()),
    }
}

/// Whether the person has signed in before this. Sessions cannot tell: old ones are cleaned away.
async fn remember_first_sign_in(
    tx: &mut AuthTx<'_, Identity>,
    session: &NewSession,
) -> AuthResult<bool> {
    let first = sqlx::query(
        "UPDATE person SET first_signed_in_at = $2 \
         WHERE id = $1 AND first_signed_in_at IS NULL AND status IN ('active', 'blocked')",
    )
    .bind(session.person_id)
    .bind(session.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(first.rows_affected() == 0)
}

/// What a session stands on.
pub(super) struct Standing {
    pub(super) tenant_id: Uuid,
    pub(super) place_id: Uuid,
    pub(super) person_id: Uuid,
    pub(super) person_epoch: u64,
    pub(super) membership_epoch: u64,
}

/// The one place that decides whether a membership gets a session or keeps it: opening and
/// refreshing both ask here. `None` when the person, the membership, or a place above is stopped,
/// or somebody was signed out since. A reason with a code of its own is an error from here.
///
/// [`SessionStore::check_session`] asks the same in its query, because it runs on every request.
pub(super) async fn admit(
    tx: &mut AuthTx<'_, Identity>,
    standing: &Standing,
) -> AuthResult<Option<Member>> {
    if !place_is_open(tx, standing.tenant_id, standing.place_id).await? {
        return Ok(None);
    }
    let member = member_of(tx, standing.tenant_id, standing.person_id).await?;
    let member = member.filter(|member| {
        member.is_active()
            && member.person_epoch == standing.person_epoch
            && member.session_epoch == standing.membership_epoch
    });
    // Only for somebody who may sign in otherwise: a stopped member learns nothing new.
    if member
        .as_ref()
        .is_some_and(|member| member.recovery_pending_since.is_some())
    {
        return Err(AuthError::RecoveryPending);
    }
    Ok(member)
}

/// Read-only preliminary check without `FOR UPDATE`: rejects unknown session IDs, invalid HMACs,
/// and wrong origins before taking any write lock on `session`.
async fn precheck_refresh(
    tx: &mut AuthTx<'_, Identity>,
    attempt: &RefreshAttempt,
) -> AuthResult<Option<RefreshRefusal>> {
    let row = sqlx::query(
        r#"
        SELECT id, origin, refresh_salt, refresh_counter, refresh_retries, rotated_at,
               revoked_at IS NOT NULL AS closed
        FROM session WHERE id = $1
        "#,
    )
    .bind(attempt.token.session_id())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(Some(RefreshRefusal::Unknown));
    };
    let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
    let salt: Vec<u8> = row.try_get("refresh_salt").map_err(map_pg_err)?;
    let refresh = RefreshRow::from_stored(StoredRefresh {
        session_id: id,
        origin: row.try_get("origin").map_err(map_pg_err)?,
        salt: SecretBytes::new(salt),
        counter: row.try_get("refresh_counter").map_err(map_pg_err)?,
        retries: row.try_get("refresh_retries").map_err(map_pg_err)?,
        rotated_at: row.try_get("rotated_at").map_err(map_pg_err)?,
        closed: row.try_get("closed").map_err(map_pg_err)?,
    })?;
    Ok(refresh
        .verify(&attempt.token, &attempt.keys, &attempt.origin)
        .err())
}

/// `lock` is `FOR UPDATE` or nothing, never text from outside.
async fn find_session(
    tx: &mut AuthTx<'_, Identity>,
    session_id: Uuid,
    lock: &'static str,
) -> AuthResult<Option<Held>> {
    let sql = format!(
        "SELECT id, tenant_id, place_id, person_id, client_id, methods, authenticated_at, \
                person_epoch, membership_epoch, origin, sender_binding_hash, dpop_jkt, refresh_salt, \
                refresh_counter, refresh_retries, rotated_at, idle_expires_at, expires_at, \
                locked_at IS NOT NULL AS locked, revoked_at IS NOT NULL AS closed \
         FROM session WHERE id = $1 {lock}"
    );
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(session_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    row.as_ref().map(Held::read).transpose()
}

/// What a refresh token deserves, before anything is written.
enum Verdict {
    Renew {
        next: RefreshRow,
        repeated: bool,
        member: Box<Member>,
    },
    Refused(RefreshRefusal),
    Theft(RefreshTheftReason),
}

async fn judge(
    tx: &mut AuthTx<'_, Identity>,
    session: &Held,
    attempt: &RefreshAttempt,
    now: DateTime<Utc>,
) -> AuthResult<Verdict> {
    let refused = |refusal| Ok(Verdict::Refused(refusal));
    let verified = match session
        .refresh
        .verify(&attempt.token, &attempt.keys, &attempt.origin)
    {
        Ok(verified) => verified,
        Err(refusal) => return refused(refusal),
    };
    if session.refresh.stored().closed {
        return refused(RefreshRefusal::Closed);
    }
    if now >= session.idle_expires_at || now >= session.expires_at {
        return refused(RefreshRefusal::Expired);
    }
    let Some(member) = admit(tx, &session.standing).await? else {
        return refused(RefreshRefusal::NotLive);
    };
    match (
        session.sender_binding_hash.as_deref(),
        attempt.sender_binding_hash.as_deref(),
    ) {
        (None, None) => {}
        (Some(bound), Some(sender)) if ct_eq_str(bound, sender) => {}
        (Some(_), _) | (None, Some(_)) => {
            return Ok(Verdict::Theft(RefreshTheftReason::OtherSender));
        }
    }
    // Enforce DPoP session binding BEFORE lock/trusted-place/rotation checks: a DPoP-bound session
    // can never downgrade to Bearer or rebind to a different key, and a refused proof leaves the
    // refresh token unspent.
    if let Some(bound_jkt) = session.dpop_jkt.as_deref() {
        let matches = attempt
            .dpop_jkt
            .as_deref()
            .is_some_and(|presented| ct_eq_str(bound_jkt, presented));
        if !matches {
            return Err(AuthError::InvalidDpopProof);
        }
    } else if let Some(jkt) = &attempt.dpop_jkt {
        ConfirmationClaim { jkt: jkt.clone() }
            .validate()
            .map_err(|_| AuthError::InvalidDpopProof)?;
    }
    let renew = |next, repeated| Verdict::Renew {
        next,
        repeated,
        member: Box::new(member),
    };
    Ok(match verified.decide(&attempt.limits, now) {
        RefreshDecision::Rotate(next) => renew(next, false),
        RefreshDecision::Repeat(next) => renew(next, true),
        RefreshDecision::Theft(theft) => Verdict::Theft(theft.reason),
        RefreshDecision::Refused(refusal) => Verdict::Refused(refusal),
    })
}

/// The order is described in [`oxi_auth_core::refresh`]: when unlocking, hold `screen_pin`
/// before `session` (`person -> screen_pin -> session`) so a concurrent `set_pin` or `remove_pin`
/// cannot slip in between or deadlock; then lock the session, read the clock, judge, and write.
async fn refresh_session(
    tx: &mut AuthTx<'_, Identity>,
    attempt: &RefreshAttempt,
) -> AuthResult<RefreshOutcome> {
    let pin_is_current = match &attempt.unlock {
        Some(proof) => lock_current_pin(tx, proof).await?,
        None => false,
    };
    let Some(session) = find_session(tx, attempt.token.session_id(), "FOR UPDATE").await? else {
        return Ok(RefreshOutcome::Refused(RefreshRefusal::Unknown));
    };
    let now = attempt.clock.now();
    let (next, repeated, member) = match judge(tx, &session, attempt, now).await? {
        Verdict::Renew {
            next,
            repeated,
            member,
        } => (next, repeated, *member),
        Verdict::Refused(refusal) => return Ok(RefreshOutcome::Refused(refusal)),
        Verdict::Theft(reason) => return close_stolen(tx, &session, reason, now).await,
    };
    let effective_dpop_jkt = session
        .dpop_jkt
        .clone()
        .or_else(|| attempt.dpop_jkt.clone());
    if session.locked {
        check_unlock(&session, attempt.unlock.as_ref(), pin_is_current)?;
    }
    // Check trusted places before rotating: refusal leaves the session open and token unspent so
    // the person can continue once back inside a trusted place.
    if member.only_from_trusted {
        let mut places = attempt.trusted_places.clone();
        places
            .networks
            .extend(active_networks_of(tx, session.standing.tenant_id).await?);
        let known_computer = match attempt.trusted_computer_hash.as_deref() {
            Some(hash) => touch_trusted_computer(tx, session.standing.tenant_id, hash, now).await?,
            None => false,
        };
        if !places
            .locate(attempt.client_address, known_computer)
            .lets_in(true)
        {
            return Err(AuthError::NotFromTrustedPlace);
        }
    }
    if attempt.idle_ttl <= chrono::TimeDelta::zero() {
        return Err(AuthError::InvalidConfig(
            "session idle lifetime must be positive".to_owned(),
        ));
    }
    let next_idle_expires_at = now.checked_add_signed(attempt.idle_ttl).ok_or_else(|| {
        AuthError::InvalidConfig("session idle expiration overflows timestamp range".to_owned())
    })?;
    let refresh_token = next.issue(&attempt.keys)?;
    let refresh = next.stored();
    sqlx::query(
        r#"
        UPDATE session
        SET refresh_counter = $2, refresh_retries = $3, rotated_at = $4, last_seen_at = $5,
            idle_expires_at = LEAST($6, expires_at), locked_at = NULL,
            dpop_jkt = COALESCE(dpop_jkt, $7)
        WHERE id = $1
        "#,
    )
    .bind(session.id)
    .bind(refresh.counter)
    .bind(refresh.retries)
    .bind(refresh.rotated_at)
    .bind(now)
    .bind(next_idle_expires_at)
    .bind(&effective_dpop_jkt)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(RefreshOutcome::Renewed(Box::new(RenewedSession {
        session_id: session.id,
        place_id: session.standing.place_id,
        client_id: session.client_id,
        methods: session.methods,
        authenticated_at: session.authenticated_at,
        member,
        refresh_token,
        dpop_jkt: effective_dpop_jkt,
        repeated,
    })))
}

/// Share-lock `person` strictly before `screen_pin` and `session` (`person -> screen_pin ->
/// session`) so concurrent erasure and `set_pin`/`remove_pin` serialize cleanly without
/// deadlocking.
async fn lock_current_pin(tx: &mut AuthTx<'_, Identity>, proof: &PinProof) -> AuthResult<bool> {
    let active: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM person WHERE id = $1 AND status = 'active' FOR SHARE")
            .bind(proof.person_id())
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if active.is_none() {
        return Ok(false);
    }
    let version = i64::try_from(proof.version())
        .map_err(|_| AuthError::Serialization("PIN version overflow".to_owned()))?;
    let current: Option<(i64, bool)> = sqlx::query_as(
        r#"
        SELECT version, hash IS NOT NULL
        FROM screen_pin
        WHERE person_id = $1
        FOR SHARE
        "#,
    )
    .bind(proof.person_id())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(matches!(current, Some((stored_version, true)) if stored_version == version))
}

/// The proof has to be of this session, this person, and the PIN they still have under lock.
fn check_unlock(session: &Held, proof: Option<&PinProof>, pin_is_current: bool) -> AuthResult<()> {
    let Some(proof) = proof else {
        return Err(AuthError::SessionLocked);
    };
    let is_theirs =
        proof.session_id() == session.id && proof.person_id() == session.standing.person_id;
    if pin_is_current && is_theirs {
        return Ok(());
    }
    Err(AuthError::WrongScreenPin {
        attempts_left: MAX_WRONG_PINS,
    })
}

/// The row a refresh holds.
struct Held {
    id: Uuid,
    standing: Standing,
    client_id: String,
    methods: Vec<String>,
    authenticated_at: DateTime<Utc>,
    sender_binding_hash: Option<String>,
    dpop_jkt: Option<String>,
    refresh: RefreshRow,
    idle_expires_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    locked: bool,
}

impl Held {
    fn read(row: &PgRow) -> AuthResult<Self> {
        let id = row.try_get("id").map_err(map_pg_err)?;
        let salt: Vec<u8> = row.try_get("refresh_salt").map_err(map_pg_err)?;
        Ok(Self {
            id,
            standing: Standing {
                tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                place_id: row.try_get("place_id").map_err(map_pg_err)?,
                person_id: row.try_get("person_id").map_err(map_pg_err)?,
                person_epoch: counter(row, "person_epoch")?,
                membership_epoch: counter(row, "membership_epoch")?,
            },
            client_id: row.try_get("client_id").map_err(map_pg_err)?,
            methods: row.try_get("methods").map_err(map_pg_err)?,
            authenticated_at: row.try_get("authenticated_at").map_err(map_pg_err)?,
            sender_binding_hash: row.try_get("sender_binding_hash").map_err(map_pg_err)?,
            dpop_jkt: row.try_get("dpop_jkt").map_err(map_pg_err)?,
            refresh: RefreshRow::from_stored(StoredRefresh {
                session_id: id,
                origin: row.try_get("origin").map_err(map_pg_err)?,
                salt: SecretBytes::new(salt),
                counter: row.try_get("refresh_counter").map_err(map_pg_err)?,
                retries: row.try_get("refresh_retries").map_err(map_pg_err)?,
                rotated_at: row.try_get("rotated_at").map_err(map_pg_err)?,
                closed: row.try_get("closed").map_err(map_pg_err)?,
            })?,
            idle_expires_at: row.try_get("idle_expires_at").map_err(map_pg_err)?,
            expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
            locked: row.try_get("locked").map_err(map_pg_err)?,
        })
    }
}

async fn close_stolen(
    tx: &mut AuthTx<'_, Identity>,
    session: &Held,
    reason: RefreshTheftReason,
    now: DateTime<Utc>,
) -> AuthResult<RefreshOutcome> {
    sqlx::query("UPDATE session SET revoked_at = $2, revoke_reason = $3 WHERE id = $1")
        .bind(session.id)
        .bind(now)
        .bind(reason.code())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let code = AuditCode::try_from(reason.code()).unwrap_or_else(|_| AuditCode::unreadable());
    let mut entry = AuditEntry::new(
        session.standing.tenant_id,
        ActionCode::from(AuthAuditAction::RefreshTokenReused),
        AuditResult::Alert,
        AuditActor::Anonymous,
        now,
    )
    .in_session(Some(session.id))
    .because(code);
    // It was done to the person, not by them.
    entry.target = Some(session.standing.person_id);
    record_audit_entry(tx, &entry).await?;
    Ok(RefreshOutcome::Theft(reason))
}

/// Whether the place and everything above it are active.
pub(super) async fn place_is_open(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    place_id: Uuid,
) -> AuthResult<bool> {
    sqlx::query_scalar(
        r#"
        SELECT NOT EXISTS (
            SELECT FROM place l, unnest(l.path) AS step (id) JOIN place up ON up.id = step.id
            WHERE l.tenant_id = $1 AND l.id = $2 AND up.status <> 'active'
        )
        "#,
    )
    .bind(tenant_id)
    .bind(place_id)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)
}

/// Close a session of a member; see [`SessionStore::revoke_session`].
pub async fn revoke_session(
    tx: &mut AuthTx<'_, Tenant>,
    owner: Option<Uuid>,
    session_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let tenant_id = tx.tenant_id();
    let closed = sqlx::query(
        r#"
        UPDATE session SET revoked_at = $4, revoke_reason = $5
        WHERE tenant_id = $1 AND id = $2
          AND ($3::uuid IS NULL OR person_id = $3)
          AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(owner)
    .bind(now)
    .bind(reason)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(closed.rows_affected() > 0)
}

/// Close a session of the person; see [`SessionStore::revoke_own_session`].
pub async fn revoke_own_session(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    session_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> AuthResult<Option<Uuid>> {
    sqlx::query_scalar(
        r#"
        UPDATE session SET revoked_at = $3, revoke_reason = $4
        WHERE id = $1 AND person_id = $2 AND revoked_at IS NULL
        RETURNING tenant_id
        "#,
    )
    .bind(session_id)
    .bind(person_id)
    .bind(now)
    .bind(reason)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)
}

/// Sign the person out everywhere and close what was open. The new version alone already ends
/// every session; the rows are closed so that a list of them tells the truth.
pub async fn revoke_sessions_of(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> AuthResult<u64> {
    sign_out_everywhere(tx, person_id, now).await?;
    let closed = sqlx::query(
        r#"
        UPDATE session SET revoked_at = $2, revoke_reason = $3
        WHERE person_id = $1 AND revoked_at IS NULL AND idle_expires_at > $2 AND expires_at > $2
        "#,
    )
    .bind(person_id)
    .bind(now)
    .bind(reason)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(closed.rows_affected())
}

/// Lock the screen of an open session of `person_id`, requiring an active screen PIN in the
/// same transaction (`person -> screen_pin -> session`).
async fn lock_screen(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    // Lock order `person -> screen_pin -> session`: share-lock `person` strictly before
    // `screen_pin` and `session` so concurrent erasure (`person -> screen_pin -> session`) and
    // `remove_pin` serialize cleanly without deadlocking or leaving a locked session alive.
    let active: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM person WHERE id = $1 AND status = 'active' FOR SHARE")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if active.is_none() {
        return Err(AuthError::ScreenPinNotSet);
    }
    let has_pin: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT hash IS NOT NULL
        FROM screen_pin
        WHERE person_id = $1
        FOR SHARE
        "#,
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if has_pin != Some(true) {
        return Err(AuthError::ScreenPinNotSet);
    }
    let changed = sqlx::query(
        r#"
        UPDATE session
        SET locked_at = COALESCE(locked_at, $4)
        WHERE tenant_id = $1 AND id = $2 AND person_id = $3
          AND revoked_at IS NULL AND idle_expires_at > $4 AND expires_at > $4
        "#,
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(person_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(changed.rows_affected() > 0)
}

/// Follows the global lock order (`person` [2] -> `screen_pin` -> `session` [5]) so concurrent
/// `set_pin` / `remove_pin` / `unlock` operations serialize cleanly without deadlocks, stale PIN
/// proofs are refused, and an already-unlocked session returns [`UnlockOutcome::AlreadyUnlocked`]
/// instead of being misclassified as a PIN change.
async fn unlock_screen_with_proof(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    session_id: Uuid,
    person_id: Uuid,
    proof: PinProof,
) -> AuthResult<UnlockOutcome> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM person WHERE id = $1 FOR SHARE")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if status.as_deref() != Some("active") {
        return Ok(UnlockOutcome::NotFound);
    }
    let pin_row = sqlx::query(
        "SELECT version FROM screen_pin WHERE person_id = $1 AND hash IS NOT NULL FOR SHARE",
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(pin_row) = pin_row else {
        return Ok(UnlockOutcome::PinChanged);
    };
    if counter(&pin_row, "version")? != proof.version() {
        return Ok(UnlockOutcome::PinChanged);
    }
    let session_row = sqlx::query(
        r#"
        SELECT locked_at FROM session
        WHERE tenant_id = $1 AND id = $2 AND person_id = $3
          AND revoked_at IS NULL
        FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(session_row) = session_row else {
        return Ok(UnlockOutcome::NotFound);
    };
    let locked_at: Option<DateTime<Utc>> = session_row.try_get("locked_at").map_err(map_pg_err)?;
    if locked_at.is_none() {
        return Ok(UnlockOutcome::AlreadyUnlocked);
    }
    let changed = sqlx::query(
        r#"
        UPDATE session
        SET locked_at = NULL
        WHERE tenant_id = $1 AND id = $2 AND person_id = $3
          AND revoked_at IS NULL AND locked_at IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if changed.rows_affected() == 1 {
        Ok(UnlockOutcome::Unlocked)
    } else {
        Ok(UnlockOutcome::AlreadyUnlocked)
    }
}
fn epoch(value: u64) -> AuthResult<i64> {
    i64::try_from(value).map_err(|_| AuthError::Serialization("version overflow".to_owned()))
}

fn decode_live(row: &PgRow) -> AuthResult<LiveSession> {
    Ok(LiveSession {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        place_id: row.try_get("place_id").map_err(map_pg_err)?,
        membership_id: row.try_get("membership_id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        client_id: row.try_get("client_id").map_err(map_pg_err)?,
        methods: row.try_get("methods").map_err(map_pg_err)?,
        authenticated_at: row.try_get("authenticated_at").map_err(map_pg_err)?,
        second_factor_at: row.try_get("second_factor_at").map_err(map_pg_err)?,
        confirmed_at: row.try_get("confirmed_at").map_err(map_pg_err)?,
        locked_at: row.try_get("locked_at").map_err(map_pg_err)?,
        dpop_jkt: row.try_get("dpop_jkt").map_err(map_pg_err)?,
        idle_expires_at: row.try_get("idle_expires_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        membership_version: counter(row, "membership_version")?,
        access_version: counter(row, "access_version")?,
    })
}

fn decode_own(row: &PgRow) -> AuthResult<OwnSession> {
    Ok(OwnSession {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        place_id: row.try_get("place_id").map_err(map_pg_err)?,
        place_name: row.try_get("place_name").map_err(map_pg_err)?,
        origin: row.try_get("origin").map_err(map_pg_err)?,
        platform: row.try_get("platform").map_err(map_pg_err)?,
        device_name: row.try_get("device_name").map_err(map_pg_err)?,
        authenticated_at: row.try_get("authenticated_at").map_err(map_pg_err)?,
        last_seen_at: row.try_get("last_seen_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        locked: row.try_get("locked").map_err(map_pg_err)?,
    })
}
