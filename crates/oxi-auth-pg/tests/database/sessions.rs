//! Sessions between real connections: who waits for whom, and what the table refuses by itself.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::{Clock, OsEntropy};
use oxi_auth_core::dpop::ed25519_jwk_thumbprint;
use oxi_auth_core::dto::MAX_EXPORT_ITEMS;
use oxi_auth_core::letters::{DeviceName, SecurityEvent};
use oxi_auth_core::password::{AdmittedPassword, PasswordCheck};
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{
    AsyncPasswordHasher, AuditStore, DynAsyncPasswordHasher, DynAttemptStore, DynScreenPinStore,
    LetterStore, MembershipStore, ScreenPinStore, SessionStore,
};
use oxi_auth_core::refresh::{
    RefreshLimits, RefreshRefusal, RefreshRow, RefreshTheftReason, RefreshToken,
};
use oxi_auth_core::screen_pin::{AdmittedPin, PinCheck, PinLength, ScreenPins};
use oxi_auth_core::session::{NewSession, RefreshAttempt, RefreshOutcome, RenewedSession};
use oxi_auth_core::sign_in::TrustedPlaces;
use oxi_auth_core::text::MAX_DEVICE_NAME_CHARS;
use oxi_auth_core::{AuthError, AuthResult, SealingKeyRing, SecretString};
use uuid::Uuid;

use super::support::{Database, Target, code, member, tenant};
use crate::PgAuthStore;
use crate::store::{open_session, revoke_session};

const SITE: &str = "https://a.example";

struct Fixed(DateTime<Utc>);

impl Clock for Fixed {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct Site {
    store: PgAuthStore,
    keys: SealingKeyRing,
    tenant: Uuid,
    alice: Member,
    start: DateTime<Utc>,
    _database: Database,
}

impl Site {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let tenant = tenant(&store).await;
        Self {
            alice: member(&store, tenant, "alice").await,
            keys: SealingKeyRing::generate("refresh-v1").unwrap(),
            store,
            tenant,
            start: Utc::now(),
            _database: database,
        }
    }

    fn at(&self, seconds: i64) -> DateTime<Utc> {
        self.start + TimeDelta::seconds(seconds)
    }

    fn session(&self, now: DateTime<Utc>) -> (NewSession, SecretString) {
        let refresh = RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, now).unwrap();
        let token = refresh.issue(&self.keys).unwrap();
        let session = NewSession {
            tenant_id: self.tenant,
            place_id: self.tenant,
            membership_id: self.alice.membership_id,
            person_id: self.alice.person_id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: self.alice.person_epoch,
            membership_epoch: self.alice.session_epoch,
            methods: vec!["pwd".to_owned(), "totp".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            now,
            idle_ttl: TimeDelta::days(7),
            lifetime: TimeDelta::days(30),
        };
        (session, token)
    }

    async fn open(&self) -> (Uuid, SecretString) {
        let (session, token) = self.session(self.start);
        let id = session.refresh.stored().session_id;
        self.store.open_session(session).await.unwrap();
        (id, token)
    }

    async fn refresh(&self, token: &SecretString, seconds: i64) -> RefreshOutcome {
        let attempt = RefreshAttempt {
            token: RefreshToken::parse(token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            unlock: None,
            dpop_jkt: None,
            keys: self.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(self.at(seconds))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        };
        self.store.refresh_session(attempt).await.unwrap()
    }

    async fn renew(&self, token: &SecretString, seconds: i64) -> RenewedSession {
        match self.refresh(token, seconds).await {
            RefreshOutcome::Renewed(renewed) => *renewed,
            other => panic!("{other:?}"),
        }
    }

    async fn alive(&self, id: Uuid) -> bool {
        let live = self.store.check_session(self.tenant, id, self.at(60)).await;
        live.unwrap().is_some()
    }
}

#[tokio::test]
async fn session_overflowing_lifetime_returns_invalid_config_without_panicking() {
    let site = Site::start().await;
    let (mut bad_session, _) = site.session(site.start);
    bad_session.lifetime = TimeDelta::MAX;
    assert!(matches!(
        site.store.open_session(bad_session).await,
        Err(AuthError::InvalidConfig(_))
    ));

    let (_, token) = site.open().await;
    let attempt = RefreshAttempt {
        token: RefreshToken::parse(&token).unwrap(),
        origin: SITE.to_owned(),
        sender_binding_hash: None,
        unlock: None,
        dpop_jkt: None,
        keys: site.keys.clone(),
        limits: RefreshLimits::default(),
        idle_ttl: TimeDelta::MAX,
        clock: Arc::new(Fixed(site.at(60))),
        client_address: None,
        trusted_computer_hash: None,
        trusted_places: TrustedPlaces::default(),
    };
    assert!(matches!(
        site.store.refresh_session(attempt).await,
        Err(AuthError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn session_carries_what_was_proved_and_ends_on_time() {
    let site = Site::start().await;
    let (id, token) = site.open().await;
    let check = async |now| {
        site.store
            .check_session(site.tenant, id, now)
            .await
            .unwrap()
    };
    let live = check(site.at(1)).await.unwrap();
    assert_eq!(live.person_id, site.alice.person_id);
    assert_eq!(live.membership_id, site.alice.membership_id);
    assert_eq!(live.methods, ["pwd", "totp"]);
    assert_eq!(live.second_factor_at, Some(live.authenticated_at));
    assert!(live.locked_at.is_none());

    let day = 24 * 60 * 60;
    assert!(check(site.at(7 * day - 1)).await.is_some());
    assert!(check(site.at(7 * day)).await.is_none(), "idle for a week");
    let mut token = token;
    for week in [6, 12, 18, 24] {
        token = site.renew(&token, week * day).await.refresh_token;
    }
    assert!(check(site.at(30 * day - 1)).await.is_some());
    assert!(check(site.at(30 * day)).await.is_none(), "a month is all");
    let late = site.refresh(&token, 30 * day).await;
    assert!(matches!(
        late,
        RefreshOutcome::Refused(RefreshRefusal::Expired)
    ));
    // Another organization does not see it.
    let foreign = tenant(&site.store).await;
    let seen = site.store.check_session(foreign, id, site.at(1)).await;
    assert!(seen.unwrap().is_none());
}

#[tokio::test]
async fn five_refreshes_at_once_are_one_rotation() {
    let site = Site::start().await;
    let (id, token) = site.open().await;
    let (a, b, c, d, e) = tokio::join!(
        site.renew(&token, 1),
        site.renew(&token, 1),
        site.renew(&token, 1),
        site.renew(&token, 1),
        site.renew(&token, 1),
    );
    let all = [a, b, c, d, e];
    let first = all[0].refresh_token.expose_secret();
    assert!(
        all.iter()
            .all(|one| one.refresh_token.expose_secret() == first)
    );
    assert_eq!(all.iter().filter(|one| !one.repeated).count(), 1);
    assert!(site.alive(id).await);
}

/// A refresh that waits for a sign-out sees it, and a sign-out that waits for a refresh still
/// closes the session.
#[tokio::test]
async fn sign_out_wins_whoever_was_first() {
    let site = Site::start().await;
    let (id, token) = site.open().await;
    let mut tx = site.store.db().tenant_write(site.tenant).await.unwrap();
    let closed = revoke_session(&mut tx, None, id, "test", site.at(1)).await;
    assert!(closed.unwrap());
    let ends = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.commit().await.unwrap();
    };
    let (outcome, ()) = tokio::join!(site.refresh(&token, 2), ends);
    assert!(
        matches!(outcome, RefreshOutcome::Refused(RefreshRefusal::Closed)),
        "{outcome:?}"
    );

    let (id, token) = site.open().await;
    let (_, closed) = tokio::join!(
        site.refresh(&token, 2),
        site.store
            .revoke_session(site.tenant, None, id, "test", site.at(3)),
    );
    assert!(closed.unwrap() && !site.alive(id).await);
}

#[tokio::test]
async fn theft_closes_the_session_and_is_written_down_with_it() {
    let site = Site::start().await;
    let (id, first) = site.open().await;
    let second = site.renew(&first, 1).await.refresh_token;
    site.renew(&second, 2).await;
    let outcome = site.refresh(&first, 3).await;
    assert!(
        matches!(outcome, RefreshOutcome::Theft(RefreshTheftReason::OldToken)),
        "{outcome:?}"
    );
    assert!(!site.alive(id).await);
    let again = site.refresh(&first, 4).await;
    assert!(matches!(
        again,
        RefreshOutcome::Refused(RefreshRefusal::Closed)
    ));
    let page = AuditQuery::new(AuditAbout::Everything, 50);
    let events = site.store.read_audit(site.tenant, page).await.unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].reason.as_deref(), Some("old_token"));
    assert_eq!(events[0].session_id, Some(id));
    assert_eq!(events[0].target_id, Some(site.alice.person_id));
    assert_eq!(events[0].actor_kind, "anonymous", "she did not do it");
}

/// The person was signed out between the check of the password and the first row of the session.
#[tokio::test]
async fn session_is_not_opened_against_an_old_version() {
    let site = Site::start().await;
    super::support::member(&site.store, site.tenant, "owner").await;
    let member = (site.tenant, site.alice.membership_id);
    let (early, _) = site.session(site.start);
    let (id, token) = site.open().await;
    let out = site.store.sign_out_here(member.0, member.1, site.at(1));
    out.await.unwrap();
    let late = site.store.open_session(early).await;
    assert!(matches!(late, Err(AuthError::InvalidSession)), "{late:?}");
    assert!(!site.alive(id).await);
    let outcome = site.refresh(&token, 2).await;
    assert!(matches!(
        outcome,
        RefreshOutcome::Refused(RefreshRefusal::NotLive)
    ));
}

#[tokio::test]
async fn organization_cannot_read_the_proof_or_touch_the_lock() {
    let site = Site::start().await;
    let (id, _) = site.open().await;
    for sql in [
        "SELECT refresh_salt FROM session WHERE id = $1",
        "SELECT refresh_counter FROM session WHERE id = $1",
        "SELECT sender_binding_hash FROM session WHERE id = $1",
        "UPDATE session SET dpop_jkt = NULL WHERE id = $1",
        "UPDATE session SET locked_at = NULL WHERE id = $1",
        "UPDATE session SET person_epoch = 9 WHERE id = $1",
        "UPDATE session SET expires_at = now() + interval '9 years' WHERE id = $1",
        "DELETE FROM session WHERE id = $1",
    ] {
        let mut tx = site.store.db().tenant_write(site.tenant).await.unwrap();
        let answer = sqlx::query(sql).bind(id).execute(tx.conn()).await;
        assert_eq!(code(answer), "42501", "{sql}");
    }
    site.store
        .set_pin(site.alice.person_id, "hash", site.start)
        .await
        .unwrap();
    assert!(matches!(
        site.store
            .lock_screen(site.tenant, Uuid::now_v7(), id, site.at(1))
            .await,
        Err(AuthError::ScreenPinNotSet)
    ));
    let bob = member(&site.store, site.tenant, "bob").await;
    site.store
        .set_pin(bob.person_id, "hash", site.start)
        .await
        .unwrap();
    assert!(
        !site
            .store
            .lock_screen(site.tenant, bob.person_id, id, site.at(1))
            .await
            .unwrap(),
        "a foreign person must not lock Alice's session"
    );
    assert!(
        site.store
            .lock_screen(site.tenant, site.alice.person_id, id, site.at(1))
            .await
            .unwrap()
    );
    let mut tx = site.store.db().tenant_read(site.tenant).await.unwrap();
    let locked: bool = sqlx::query_scalar("SELECT locked_at IS NOT NULL FROM session")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert!(locked, "it can see the lock");
}

#[tokio::test]
async fn every_sign_in_removes_a_little_of_what_has_expired() {
    let site = Site::start().await;
    let old = site.start - TimeDelta::days(40);
    let mut tx = site.store.db().identity_write().await.unwrap();
    for _ in 0..3 {
        open_session(&mut tx, &site.session(old).0).await.unwrap();
    }
    tx.commit().await.unwrap();
    let count = async || {
        let mut tx = site.store.db().tenant_read(site.tenant).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM session")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        rows
    };
    // The second and the third of the old ones cleaned as well, up to two each.
    let left = count().await;
    let (id, _) = site.open().await;
    assert!(count().await <= left && site.alive(id).await);
    site.open().await;
    assert_eq!(count().await, 2, "only the living ones stay");
}

#[tokio::test]
async fn a_new_device_is_news_after_the_first_sign_in() {
    let site = Site::start().await;
    let firefox = DeviceName::from_user_agent("Firefox/145.0 (Linux)");
    for (seconds, new_device, expected) in [
        (0, Some(&firefox), 0),
        (1, None, 0),
        (2, Some(&firefox), 1),
        // Months later the sessions are cleaned away, and it is news still.
        (300 * 86_400, Some(&firefox), 1),
    ] {
        let (mut session, _) = site.session(site.at(seconds));
        session.new_device = new_device.cloned();
        site.store.open_session(session).await.unwrap();
        let letters = site.store.take_letters(site.at(seconds), 10).await.unwrap();
        assert_eq!(letters.len(), expected, "after {seconds} seconds");
        for letter in letters {
            assert_eq!(letter.event, SecurityEvent::NewDevice);
            assert_eq!(letter.device.as_ref(), Some(&firefox));
            assert_eq!(letter.site.as_deref(), Some(SITE));
            assert_eq!(letter.place, [site.tenant]);
            site.store.finish_letter(letter.id).await.unwrap();
        }
    }

    let (mut session, _) = site.session(site.at(3));
    session.new_device = Some(firefox);
    session.membership_epoch += 1;
    site.store.open_session(session).await.unwrap_err();
    let letters = site.store.take_letters(site.at(3), 10).await.unwrap();
    assert!(letters.is_empty(), "nobody has signed in");
}

/// Forged refresh tokens carrying a victim's real `session_id` and a known `key_id` must be
/// rejected on a read-only snapshot without opening `identity_write` or waiting on `FOR UPDATE`.
#[tokio::test]
async fn forged_refresh_rejects_without_waiting_on_session_row_lock() {
    let site = Site::start().await;
    let (id, valid) = site.open().await;

    // Tamper the final character of the base64url MAC while keeping key_id and session_id intact.
    let mut forged_raw = valid.expose_secret().to_owned();
    let replacement = if forged_raw.pop() == Some('A') {
        'E'
    } else {
        'A'
    };
    forged_raw.push(replacement);
    let forged = SecretString::new(forged_raw);

    // Hold an exclusive FOR UPDATE lock on the victim's session row.
    let mut holder = site.store.db().identity_write().await.unwrap();
    sqlx::query("SELECT id FROM session WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_one(holder.conn())
        .await
        .unwrap();

    // Forged MAC must fail immediately with BadSignature instead of blocking on FOR UPDATE or
    // hitting lock_timeout (AuthError::Busy).
    let started = std::time::Instant::now();
    let bad_mac = site.refresh(&forged, 1).await;
    assert!(
        matches!(
            bad_mac,
            RefreshOutcome::Refused(RefreshRefusal::BadSignature)
        ),
        "{bad_mac:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1_000),
        "forged MAC waited on session row lock: {:?}",
        started.elapsed()
    );

    // Wrong origin must also be refused on the read-only snapshot without waiting on FOR UPDATE.
    let started = std::time::Instant::now();
    let wrong_origin = site
        .store
        .refresh_session(RefreshAttempt {
            token: RefreshToken::parse(&valid).unwrap(),
            origin: "https://other.example".to_owned(),
            sender_binding_hash: None,
            unlock: None,
            dpop_jkt: None,
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(1))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await
        .unwrap();
    assert!(
        matches!(
            wrong_origin,
            RefreshOutcome::Refused(RefreshRefusal::OtherSite)
        ),
        "{wrong_origin:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1_000),
        "wrong origin waited on session row lock: {:?}",
        started.elapsed()
    );

    holder.rollback().await.unwrap();
    // Genuine token still refreshes cleanly once the lock is released.
    let renewed = site.renew(&valid, 2).await;
    assert_eq!(renewed.session_id, id);
}

#[tokio::test]
async fn list_active_sessions_of_bounds_to_max_export_items_newest_first() {
    let site = Site::start().await;
    let total = i64::try_from(MAX_EXPORT_ITEMS + 15).unwrap();
    let salt = [0xAB_u8; 32];
    let mut tx = site.store.db().identity_write().await.unwrap();
    sqlx::query(
        r#"
        INSERT INTO session (
            id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
            person_epoch, membership_epoch, methods, authenticated_at, confirmed_at,
            refresh_salt, refresh_counter, refresh_retries, rotated_at, created_at,
            last_seen_at, idle_expires_at, expires_at
        )
        SELECT uuidv7(), $1, $1, $2, $3, $4, 'browser', 'web-' || lpad(i::text, 4, '0'),
               $5, $6, ARRAY['pwd']::text[],
               $7 + make_interval(secs => i),
               $7 + make_interval(secs => i),
               $8, 1, 0,
               $7 + make_interval(secs => i),
               $7 + make_interval(secs => i),
               $7 + make_interval(secs => i),
               $9, $10
        FROM generate_series(0, $11 - 1) AS i
        "#,
    )
    .bind(site.tenant)
    .bind(site.alice.membership_id)
    .bind(site.alice.person_id)
    .bind(SITE)
    .bind(i64::try_from(site.alice.person_epoch).unwrap())
    .bind(i64::try_from(site.alice.session_epoch).unwrap())
    .bind(site.start)
    .bind(salt.as_slice())
    .bind(site.start + TimeDelta::days(7))
    .bind(site.start + TimeDelta::days(30))
    .bind(total)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let listed = site
        .store
        .list_active_sessions_of(site.alice.person_id, site.at(total + 10))
        .await
        .unwrap();
    assert_eq!(listed.len(), MAX_EXPORT_ITEMS);
    assert_eq!(listed[0].client_id, format!("web-{:04}", total - 1));
    assert_eq!(
        listed[MAX_EXPORT_ITEMS - 1].client_id,
        format!(
            "web-{:04}",
            total - i64::try_from(MAX_EXPORT_ITEMS).unwrap()
        )
    );
    for pair in listed.windows(2) {
        assert!(
            pair[0].authenticated_at >= pair[1].authenticated_at,
            "sessions must be ordered newest first"
        );
    }
}

/// Fast deterministic hasher for lock-order tests that need a real `PinProof` without spending
/// Argon2 time inside the lock window.
struct FastTestHasher;

impl AsyncPasswordHasher for FastTestHasher {
    async fn hash_new_password(&self, _password: AdmittedPassword) -> AuthResult<String> {
        Err(AuthError::InvalidConfig("unused in test".to_owned()))
    }

    async fn hash_screen_pin(&self, pin: AdmittedPin) -> AuthResult<String> {
        Ok(format!("pin:{}", pin.keyed().expose_secret()))
    }

    async fn verify_password(&self, password: SecretString, stored_hash: String) -> AuthResult<()> {
        if stored_hash == format!("pin:{}", password.expose_secret()) {
            Ok(())
        } else {
            Err(AuthError::InvalidCredentials)
        }
    }

    async fn check_sign_in(
        &self,
        _password: SecretString,
        _stored_hash: Option<String>,
    ) -> AuthResult<PasswordCheck> {
        Ok(PasswordCheck::Refused)
    }
}

/// `lock_screen` and `lock_current_pin` (called on unlock/refresh) MUST acquire
/// `person FOR SHARE` strictly before `screen_pin FOR SHARE` and `session`, matching erasure's
/// `person -> screen_pin -> session` lock order so concurrent erasure never deadlocks (`40P01`).
#[tokio::test]
async fn lock_screen_and_unlock_refresh_follow_person_screen_pin_session_lock_order() {
    let site = Site::start().await;
    let pins = ScreenPins::new(
        Arc::from(DynScreenPinStore::new_box(site.store.clone())),
        Arc::from(DynAttemptStore::new_box(site.store.clone())),
        Arc::from(DynAsyncPasswordHasher::new_box(FastTestHasher)),
        SecretString::new("test-pseudonym-salt-for-lock-order"),
        PinLength::default(),
    );
    pins.set(
        site.alice.person_id,
        &SecretString::new("482915"),
        site.start,
    )
    .await
    .unwrap();

    let (id_to_lock, _) = site.open().await;
    let (id_locked, locked_token) = site.open().await;
    assert!(
        site.store
            .lock_screen(site.tenant, site.alice.person_id, id_locked, site.at(1))
            .await
            .unwrap()
    );
    let PinCheck::Right(proof) = pins
        .check(
            id_locked,
            site.alice.person_id,
            &SecretString::new("482915"),
        )
        .await
        .unwrap()
    else {
        panic!("expected PinProof");
    };

    // Simulate erasure (`erase_credentials` / `erase_profile`): acquire `person FOR NO KEY UPDATE`
    // FIRST, then while holding `person`, let both `lock_screen` and `refresh_session(unlock)`
    // enter PostgreSQL. Because both MUST wait on `person FOR SHARE` before touching `screen_pin`,
    // our erasure transaction can delete `screen_pin` and `session` immediately without deadlocking!
    let mut erasure_tx = site.store.db().identity_write().await.unwrap();
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR NO KEY UPDATE")
        .bind(site.alice.person_id)
        .fetch_one(erasure_tx.conn())
        .await
        .unwrap();

    let lock_store = site.store.clone();
    let (tenant, alice_id, at_2) = (site.tenant, site.alice.person_id, site.at(2));
    let lock_task = tokio::spawn(async move {
        lock_store
            .lock_screen(tenant, alice_id, id_to_lock, at_2)
            .await
    });

    let unlock_store = site.store.clone();
    let unlock_attempt = RefreshAttempt {
        dpop_jkt: None,
        token: RefreshToken::parse(&locked_token).unwrap(),
        origin: SITE.to_owned(),
        sender_binding_hash: None,
        unlock: Some(proof),
        keys: site.keys.clone(),
        limits: RefreshLimits::default(),
        idle_ttl: TimeDelta::days(7),
        clock: Arc::new(Fixed(site.at(2))),
        client_address: None,
        trusted_computer_hash: None,
        trusted_places: TrustedPlaces::default(),
    };
    let unlock_task =
        tokio::spawn(async move { unlock_store.refresh_session(unlock_attempt).await });

    // Give both tasks time to reach PostgreSQL and block on `person FOR SHARE`.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Must NOT deadlock or block on `screen_pin`!
    sqlx::query("DELETE FROM screen_pin WHERE person_id = $1")
        .bind(site.alice.person_id)
        .execute(erasure_tx.conn())
        .await
        .expect("DELETE FROM screen_pin must not deadlock against lock_screen/lock_current_pin");
    sqlx::query("DELETE FROM session WHERE person_id = $1")
        .bind(site.alice.person_id)
        .execute(erasure_tx.conn())
        .await
        .expect("DELETE FROM session must not deadlock against lock_screen/lock_current_pin");
    sqlx::query(
        "UPDATE person SET status = 'erased', status_changed_at = $2, display_name = NULL, \
         name_confirmed_at = NULL, locale = NULL, first_signed_in_at = NULL \
         WHERE id = $1",
    )
    .bind(site.alice.person_id)
    .bind(site.at(2))
    .execute(erasure_tx.conn())
    .await
    .unwrap();
    erasure_tx.commit().await.unwrap();

    let lock_result = lock_task.await.unwrap();
    assert!(
        matches!(lock_result, Err(AuthError::ScreenPinNotSet)),
        "expected clean ScreenPinNotSet after erasure, not deadlock/Busy: {lock_result:?}"
    );
    let unlock_result = unlock_task.await.unwrap();
    assert!(
        matches!(
            unlock_result,
            Ok(RefreshOutcome::Refused(RefreshRefusal::Unknown))
        ),
        "expected clean Refused(Unknown) after erasure, not deadlock/Busy: {unlock_result:?}"
    );
}

/// `NewSession.device_name` is validated in `open_session` (<= 64 chars, no control or
/// bidi chars) and bounded by the PostgreSQL `session_device_name_length` CHECK constraint while
/// preserving `NULL` compatibility for `v0.2.1`.
#[tokio::test]
async fn session_device_name_validation_and_sql_check_constraint() {
    let site = Site::start().await;

    // Valid trimmed device name, exact 64-char Unicode name, whitespace-only -> NULL, and NULL.
    let exact_64 = crate::test_text::get("device_character").repeat(MAX_DEVICE_NAME_CHARS);
    for (input, expected) in [
        (
            Some("  Chrome, Windows  ".to_owned()),
            Some("Chrome, Windows"),
        ),
        (Some(exact_64.clone()), Some(exact_64.as_str())),
        (Some("   ".to_owned()), None),
        (None, None),
    ] {
        let (mut session, _) = site.session(site.start);
        let sid = session.refresh.stored().session_id;
        session.device_name = input;
        site.store.open_session(session).await.unwrap();
        let listed = site
            .store
            .sessions_of(site.alice.person_id, site.at(1))
            .await
            .unwrap();
        let found = listed.into_iter().find(|s| s.id == sid).unwrap();
        assert_eq!(found.device_name.as_deref(), expected);
    }

    // Too long (> 64 chars), control characters, line breaks, and bidi overrides are rejected.
    let too_long = "x".repeat(MAX_DEVICE_NAME_CHARS + 1);
    for bad in [
        too_long.as_str(),
        "Chrome\nWindows",
        "Chrome\rWindows",
        "Chrome\tWindows",
        "Chrome\0Windows",
        "Chrome\u{2028}Windows",
        "Chrome\u{202E}Windows",
        "Chrome\u{2066}Windows",
    ] {
        let (mut session, _) = site.session(site.start);
        session.device_name = Some(bad.to_owned());
        let err = site.store.open_session(session).await;
        assert!(
            matches!(err, Err(AuthError::InvalidConfig(_))),
            "expected InvalidConfig for {bad:?}, got {err:?}"
        );
    }

    // Direct SQL bypassing Rust validation is still rejected by PostgreSQL CHECK (SQLSTATE 23514).
    let salt = [0xCD_u8; 32];
    for bad_sql_value in ["", &"x".repeat(65)] {
        let mut tx = site.store.db().identity_write().await.unwrap();
        let res = sqlx::query(
            r#"
            INSERT INTO session (
                id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
                person_epoch, membership_epoch, methods, authenticated_at, confirmed_at,
                refresh_salt, refresh_counter, refresh_retries, rotated_at, created_at,
                last_seen_at, idle_expires_at, expires_at, device_name
            )
            VALUES (
                uuidv7(), $1, $1, $2, $3, $4, 'browser', 'web',
                $5, $6, ARRAY['pwd']::text[], $7, $7,
                $8, 1, 0, $7, $7, $7, $9, $10, $11
            )
            "#,
        )
        .bind(site.tenant)
        .bind(site.alice.membership_id)
        .bind(site.alice.person_id)
        .bind(SITE)
        .bind(i64::try_from(site.alice.person_epoch).unwrap())
        .bind(i64::try_from(site.alice.session_epoch).unwrap())
        .bind(site.start)
        .bind(salt.as_slice())
        .bind(site.start + TimeDelta::days(7))
        .bind(site.start + TimeDelta::days(30))
        .bind(bad_sql_value)
        .execute(tx.conn())
        .await;
        assert_eq!(
            code(res),
            "23514",
            "SQL CHECK must reject device_name of len {}",
            bad_sql_value.len()
        );
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn dpop_bound_session_blocks_bearer_downgrade_and_key_rebind_and_pins_legacy_upgrades() {
    let site = Site::start().await;
    let jkt_a = ed25519_jwk_thumbprint(&[0x11; 32]);
    let jkt_b = ed25519_jwk_thumbprint(&[0x22; 32]);

    // Malformed dpop_jkt is refused before inserting into PostgreSQL.
    let (mut bad_session, _) = site.session(site.start);
    bad_session.dpop_jkt = Some("too-short".to_owned());
    assert!(matches!(
        site.store.open_session(bad_session).await,
        Err(AuthError::InvalidDpopProof)
    ));

    // Open a DPoP-bound session pinned to jkt_a.
    let (mut bound_session, bound_token) = site.session(site.start);
    let bound_id = bound_session.refresh.stored().session_id;
    bound_session.dpop_jkt = Some(jkt_a.clone());
    site.store.open_session(bound_session).await.unwrap();
    let live_bound = site
        .store
        .check_session(site.tenant, bound_id, site.at(1))
        .await
        .unwrap()
        .expect("bound session must be live");
    assert_eq!(live_bound.dpop_jkt.as_deref(), Some(jkt_a.as_str()));

    // Refresh without dpop_jkt (downgrade to Bearer) is refused without rotating or closing.
    let downgrade = site
        .store
        .refresh_session(RefreshAttempt {
            unlock: None,
            token: RefreshToken::parse(&bound_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            dpop_jkt: None,
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(1))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await;
    assert!(matches!(downgrade, Err(AuthError::InvalidDpopProof)));

    // Refresh with another key jkt_b (rebind attempt) is refused without rotating or closing.
    let rebind = site
        .store
        .refresh_session(RefreshAttempt {
            unlock: None,
            token: RefreshToken::parse(&bound_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            dpop_jkt: Some(jkt_b.clone()),
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(2))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await;
    assert!(matches!(rebind, Err(AuthError::InvalidDpopProof)));
    assert!(site.alive(bound_id).await);

    // Refresh with the bound key jkt_a still accepts the unrotated token and returns Some(jkt_a).
    let renewed = site
        .store
        .refresh_session(RefreshAttempt {
            unlock: None,
            token: RefreshToken::parse(&bound_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            dpop_jkt: Some(jkt_a.clone()),
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(3))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await
        .unwrap();
    let RefreshOutcome::Renewed(renewed) = renewed else {
        panic!("expected Renewed, got {renewed:?}");
    };
    assert_eq!(renewed.dpop_jkt.as_deref(), Some(jkt_a.as_str()));

    // Legacy session (dpop_jkt = NULL) refreshed with jkt_b pins to jkt_b and refuses future
    // downgrades or rebinding to jkt_a.
    let (legacy_id, legacy_token) = site.open().await;
    let live_legacy_before = site
        .store
        .check_session(site.tenant, legacy_id, site.at(3))
        .await
        .unwrap()
        .expect("legacy session must be live");
    assert_eq!(live_legacy_before.dpop_jkt, None);
    let upgraded = site
        .store
        .refresh_session(RefreshAttempt {
            unlock: None,
            token: RefreshToken::parse(&legacy_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            dpop_jkt: Some(jkt_b.clone()),
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(4))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await
        .unwrap();
    let RefreshOutcome::Renewed(upgraded) = upgraded else {
        panic!("expected Renewed, got {upgraded:?}");
    };
    assert_eq!(upgraded.session_id, legacy_id);
    assert_eq!(upgraded.dpop_jkt.as_deref(), Some(jkt_b.as_str()));
    let live_legacy_after = site
        .store
        .check_session(site.tenant, legacy_id, site.at(4))
        .await
        .unwrap()
        .expect("upgraded legacy session must be live");
    assert_eq!(live_legacy_after.dpop_jkt.as_deref(), Some(jkt_b.as_str()));

    let legacy_downgrade = site
        .store
        .refresh_session(RefreshAttempt {
            unlock: None,
            token: RefreshToken::parse(&upgraded.refresh_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            dpop_jkt: None,
            keys: site.keys.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(Fixed(site.at(5))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await;
    assert!(matches!(legacy_downgrade, Err(AuthError::InvalidDpopProof)));

    // Confirm PostgreSQL CHECK constraint `session_dpop_jkt_len` itself rejects non-43-char values.
    let mut tx = site.store.db().identity_write().await.unwrap();
    let bad_len = sqlx::query("UPDATE session SET dpop_jkt = 'short' WHERE id = $1")
        .bind(legacy_id)
        .execute(tx.conn())
        .await;
    assert_eq!(code(bad_len), "23514");
    tx.rollback().await.unwrap();
}
