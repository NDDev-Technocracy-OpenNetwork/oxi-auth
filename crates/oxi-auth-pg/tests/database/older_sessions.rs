//! Exchanging older-system sessions and the 4 bridge calls for legacy mobile apps, on real PG 19.

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::import::{
    ImportKey, ImportedContact, ImportedMembership, ImportedPassword, ImportedPerson,
    ImportedState, Standing,
};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::older_session::{
    BridgeOpenOutcome, BridgeRenewOutcome, EXCHANGED_METHOD, ExchangeOlderSession, ExchangeOutcome,
    ExchangeRefusal, OlderSession, OpenBridgeSession, RenewBridgeSession,
};
use oxi_auth_core::ports::{
    ByServer, CredentialStore, FactorStore, ImportStore, MembershipStore, OlderSessionStore,
    PeopleStore, ScreenPinStore, SessionStore,
};
use oxi_auth_core::refresh::{RefreshLimits, RefreshRefusal, RefreshToken};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing};
use oxi_auth_core::session::{RefreshAttempt, RefreshOutcome};
use oxi_auth_core::sign_in::TrustedPlaces;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, SecretString};
use uuid::Uuid;

use super::support::{Database, Target, email, tenant};
use crate::PgAuthStore;

const HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SITE: &str = "https://acme.example";

#[derive(Clone)]
struct FrozenClock(Arc<Mutex<DateTime<Utc>>>);

impl FrozenClock {
    fn at(now: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(now)))
    }

    fn set(&self, now: DateTime<Utc>) {
        *self.0.lock().unwrap() = now;
    }

    fn advance(&self, delta: Duration) {
        *self.0.lock().unwrap() += delta;
    }
}

impl Clock for FrozenClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

/// `database` is placed last so pools drop before `DROP DATABASE`.
struct World {
    store: PgAuthStore,
    organization: Uuid,
    database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let organization = tenant(&store).await;
        Self {
            store,
            organization,
            database,
        }
    }

    async fn import_reader(
        &self,
        name: &str,
        requires_second_factor: bool,
        now: DateTime<Utc>,
    ) -> Uuid {
        let key = ImportKey::new(&SecretString::new("salt-of-import")).unwrap();
        let id = Uuid::now_v7();
        let record = ImportedPerson {
            id,
            state: ImportedState::Active,
            display_name: None,
            locale: Some("en".to_owned()),
            created_at: now - Duration::days(90),
            contacts: vec![ImportedContact {
                contact: email(name),
                standing: Standing::Proved {
                    at: now - Duration::days(90),
                },
            }],
            password: ImportedPassword::from_hash(HASH),
            password_version: Some(1),
            memberships: vec![ImportedMembership {
                tenant_id: self.organization,
                suspended: false,
                requires_second_factor,
                roles: Vec::new(),
            }],
            consents: Vec::new(),
            left_out: Vec::new(),
        };
        self.store
            .import_people(&key, &[record], now)
            .await
            .unwrap();
        id
    }
}

fn start_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap()
}

fn older(person_id: Uuid, fingerprint: &str, now: DateTime<Utc>) -> OlderSession {
    OlderSession {
        person_id,
        fingerprint: fingerprint.to_owned(),
        authenticated_at: now - Duration::days(45),
        expires_at: now + Duration::days(365),
    }
}

fn mobile_exchange(
    organization: Uuid,
    older: OlderSession,
    now: DateTime<Utc>,
) -> ExchangeOlderSession {
    ExchangeOlderSession {
        tenant_id: organization,
        place_id: organization,
        origin: SITE.to_owned(),
        client_id: "mobile".to_owned(),
        client: ClientKind::App,
        sender_binding_hash: None,
        dpop_jkt: None,
        older,
        keys: SealingKeyRing::generate("k1").unwrap(),
        idle_ttl: Duration::days(7),
        lifetime: Duration::days(30),
        clock: Arc::new(FrozenClock::at(now)),
    }
}

#[tokio::test]
async fn repeated_exchange_must_prove_the_original_client_key() {
    use oxi_auth_core::dpop::ed25519_jwk_thumbprint;

    let world = World::start().await;
    let now = start_time();
    let reader = world.import_reader("reader", false, now).await;
    let mut request = mobile_exchange(world.organization, older(reader, "phone-key", now), now);
    request.dpop_jkt = Some(ed25519_jwk_thumbprint(&[1; 32]));
    let exchange = |req| world.store.exchange_older_session(req);
    let ExchangeOutcome::Exchanged(first) = exchange(request.clone()).await.unwrap() else {
        panic!("first exchange was refused");
    };
    let binding = request.dpop_jkt.take();
    let live = world
        .store
        .check_session(world.organization, first.session_id, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(live.dpop_jkt, binding);
    for wrong in [None, Some(ed25519_jwk_thumbprint(&[2; 32]))] {
        request.dpop_jkt = wrong;
        assert!(matches!(
            exchange(request.clone()).await.unwrap(),
            ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
        ));
    }
    request.dpop_jkt = binding;
    assert!(matches!(
        exchange(ExchangeOlderSession {
            client_id: "other-app".to_owned(),
            ..request.clone()
        })
        .await
        .unwrap(),
        ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
    ));
    let ExchangeOutcome::Exchanged(repeat) = exchange(request).await.unwrap() else {
        panic!("matching key was refused");
    };
    assert!(repeat.repeated);
    assert_eq!(first.session_id, repeat.session_id);
}

#[tokio::test]
async fn repeated_exchange_requires_the_same_bff() {
    let world = World::start().await;
    let now = start_time();
    let reader = world.import_reader("reader", false, now).await;
    let mut request = mobile_exchange(world.organization, older(reader, "bff", now), now);
    request.sender_binding_hash = Some("original-sender".to_owned());
    let exchange = |req| world.store.exchange_older_session(req);
    let ExchangeOutcome::Exchanged(first) = exchange(request.clone()).await.unwrap() else {
        panic!("first exchange was refused");
    };
    for sender_binding_hash in [None, Some("other-sender".to_owned())] {
        let changed = ExchangeOlderSession {
            sender_binding_hash,
            ..request.clone()
        };
        assert!(matches!(
            exchange(changed).await.unwrap(),
            ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
        ));
    }
    assert!(matches!(
        exchange(request).await.unwrap(),
        ExchangeOutcome::Exchanged(repeat) if repeat.repeated && repeat.session_id == first.session_id
    ));
}

#[tokio::test]
async fn bridge_cannot_reopen_a_browser_or_proof_bound_session() {
    use oxi_auth_core::dpop::ed25519_jwk_thumbprint;

    let world = World::start().await;
    let now = start_time();
    let reader = world.import_reader("reader", false, now).await;
    let key = ed25519_jwk_thumbprint(&[1; 32]);
    for (fp, client, sender, dpop) in [
        ("browser", ClientKind::Browser, None, None),
        ("bff", ClientKind::App, Some("sender"), None),
        ("dpop", ClientKind::App, None, Some(key)),
    ] {
        let mut request = mobile_exchange(world.organization, older(reader, fp, now), now);
        request.client = client;
        request.sender_binding_hash = sender.map(str::to_owned);
        request.dpop_jkt = dpop;
        let exchange = |req| world.store.exchange_older_session(req);
        let ExchangeOutcome::Exchanged(first) = exchange(request.clone()).await.unwrap() else {
            panic!("first exchange was refused");
        };
        let open = OpenBridgeSession {
            tenant_id: request.tenant_id,
            place_id: request.place_id,
            origin: request.origin.clone(),
            client_id: request.client_id.clone(),
            older: request.older.clone(),
            idle_ttl: request.idle_ttl,
            lifetime: request.lifetime,
            now,
        };
        assert!(
            matches!(
                world.store.open_bridge_session(open).await.unwrap(),
                BridgeOpenOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
            ),
            "bridge reopened {fp} session"
        );
        assert!(matches!(
            exchange(request).await.unwrap(),
            ExchangeOutcome::Exchanged(repeat) if repeat.repeated && repeat.session_id == first.session_id
        ));
    }
}

#[tokio::test]
async fn exchange_preserves_auth_time_repeats_within_five_minutes_and_refuses_late_or_rotated_without_closing()
 {
    let world = World::start().await;
    let t0 = start_time();
    let clock = FrozenClock::at(t0);
    let reader = world.import_reader("reader", false, t0).await;
    let ring1 = SealingKeyRing::generate("k1").unwrap();
    let old = older(reader, "fp-phone-1", t0);

    let req = |keys: &SealingKeyRing, old: &OlderSession| ExchangeOlderSession {
        dpop_jkt: None,
        tenant_id: world.organization,
        place_id: world.organization,
        origin: SITE.to_owned(),
        client_id: "northwind-ios".to_owned(),
        client: ClientKind::App,
        sender_binding_hash: None,
        older: old.clone(),
        keys: keys.clone(),
        idle_ttl: Duration::days(7),
        lifetime: Duration::days(30),
        clock: Arc::new(clock.clone()),
    };

    let ExchangeOutcome::Exchanged(first) = world
        .store
        .exchange_older_session(req(&ring1, &old))
        .await
        .unwrap()
    else {
        panic!("expected first exchange to succeed");
    };
    assert!(!first.repeated);
    assert_eq!(first.methods, [EXCHANGED_METHOD]);
    assert_eq!(first.authenticated_at, old.authenticated_at);

    for changed in [
        ExchangeOlderSession {
            origin: "https://other.example".to_owned(),
            ..req(&ring1, &old)
        },
        ExchangeOlderSession {
            place_id: Uuid::now_v7(),
            ..req(&ring1, &old)
        },
        ExchangeOlderSession {
            sender_binding_hash: Some("other-sender".to_owned()),
            ..req(&ring1, &old)
        },
        ExchangeOlderSession {
            client: ClientKind::Browser,
            ..req(&ring1, &old)
        },
    ] {
        assert!(matches!(
            world.store.exchange_older_session(changed).await.unwrap(),
            ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
        ));
    }

    let live = world
        .store
        .check_session(world.organization, first.session_id, t0)
        .await
        .unwrap()
        .expect("session is live");
    assert_eq!(live.authenticated_at, old.authenticated_at);
    assert_eq!(
        live.confirmed_at, old.authenticated_at,
        "exchange must never grant fresh step-up credit"
    );

    // Repeat within 5 minutes AFTER rotating the active refresh signing key: returns same
    // session, different token signed with k2, and BOTH tokens work against ring2!
    clock.advance(Duration::minutes(4) + Duration::seconds(50));
    let mut ring2 = ring1.clone();
    ring2.rotate(SealingKey::generate("k2").unwrap()).unwrap();
    let ExchangeOutcome::Exchanged(repeat) = world
        .store
        .exchange_older_session(req(&ring2, &old))
        .await
        .unwrap()
    else {
        panic!("expected repeat within 5 minutes to succeed");
    };
    assert!(repeat.repeated);
    assert_eq!(repeat.session_id, first.session_id);
    assert_ne!(
        repeat.refresh_token.expose_secret(),
        first.refresh_token.expose_secret(),
        "new active key signs a different token"
    );

    // Late repeat (past 5 minutes) is refused and MUST NOT close the live session.
    clock.set(t0 + Duration::minutes(5) + Duration::seconds(1));
    let late = world
        .store
        .exchange_older_session(req(&ring2, &old))
        .await
        .unwrap();
    assert!(matches!(
        late,
        ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
    ));
    assert!(
        world
            .store
            .check_session(world.organization, first.session_id, clock.now())
            .await
            .unwrap()
            .is_some(),
        "late repeat must leave the live session open"
    );

    // Refresh with the FIRST token (signed by k1, still in ring2) works, advancing counter to 2.
    let parsed_first = RefreshToken::parse(&first.refresh_token).unwrap();
    let outcome = world
        .store
        .refresh_session(RefreshAttempt {
            dpop_jkt: None,
            token: parsed_first,
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            keys: ring2.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: Duration::days(7),
            clock: Arc::new(clock.clone()),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
            unlock: None,
        })
        .await
        .unwrap();
    assert!(matches!(outcome, RefreshOutcome::Renewed(_)));

    // Repeating with the repeat token (signed by k2, same counter = 1) right after also works as
    // a refresh repeat (proving BOTH tokens from k1 and k2 were valid for counter 1!).
    let parsed_repeat = RefreshToken::parse(&repeat.refresh_token).unwrap();
    let outcome2 = world
        .store
        .refresh_session(RefreshAttempt {
            dpop_jkt: None,
            token: parsed_repeat,
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            keys: ring2.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: Duration::days(7),
            clock: Arc::new(clock.clone()),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
            unlock: None,
        })
        .await
        .unwrap();
    assert!(matches!(outcome2, RefreshOutcome::Renewed(_)));

    // Even if clock is back within 5 minutes, refresh_counter > 1 refuses exchange WITHOUT closing
    // the live session!
    clock.set(t0 + Duration::minutes(2));
    let after_rotate = world
        .store
        .exchange_older_session(req(&ring2, &old))
        .await
        .unwrap();
    assert!(matches!(
        after_rotate,
        ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
    ));
    assert!(
        world
            .store
            .check_session(world.organization, first.session_id, clock.now())
            .await
            .unwrap()
            .is_some(),
        "post-rotation repeat must leave the live session open"
    );

    // Even after the native session expires and is cleaned up on day 31, the fingerprint stays
    // until old_expires_at (day 365) so the old token cannot be exchanged a second time.
    let day31 = t0 + Duration::days(31);
    clock.set(day31);
    let other_reader = world.import_reader("other", false, day31).await;
    let other_old = older(other_reader, "fp-other", day31);
    // Opening another session triggers open_session's expired-session cleanup (`DELETE FROM session`).
    assert!(matches!(
        world
            .store
            .exchange_older_session(req(&ring2, &other_old))
            .await
            .unwrap(),
        ExchangeOutcome::Exchanged(_)
    ));
    let re_exchange = world
        .store
        .exchange_older_session(req(&ring2, &old))
        .await
        .unwrap();
    assert!(matches!(
        re_exchange,
        ExchangeOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
    ));

    // Background cleanup removes fingerprints only once `old_expires_at` has passed.
    assert_eq!(
        world
            .store
            .clean_exchanged_sessions(old.expires_at - Duration::seconds(1))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        world
            .store
            .clean_exchanged_sessions(old.expires_at)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn exchange_refuses_second_factor_post_import_sign_out_and_finish_import() {
    let world = World::start().await;
    let t0 = start_time();
    let clock = FrozenClock::at(t0);
    let ring = SealingKeyRing::generate("k1").unwrap();

    let staff_mfa = world.import_reader("staff", true, t0).await;
    let with_totp = world.import_reader("totp", false, t0).await;
    let with_passkey = world.import_reader("passkey", false, t0).await;
    let signed_out = world.import_reader("signedout", false, t0).await;
    let pw_changed = world.import_reader("pwchanged", false, t0).await;
    let blocked_then_free = world.import_reader("blocked", false, t0).await;
    let still_ok = world.import_reader("stillok", false, t0).await;

    // Enroll TOTP on `with_totp`.
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: with_totp,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "pg-test-realm", with_totp, 1)
            .unwrap(),
        recovery_code_hashes: vec!["h1".to_owned()],
        created_at: t0,
        expires_at: t0 + Duration::minutes(10),
    };
    world
        .store
        .stage_pending_totp(pending.clone())
        .await
        .unwrap();
    world
        .store
        .confirm_pending_totp(with_totp, pending.enrollment_id, 1, &Occasion::at(t0))
        .await
        .unwrap();

    // Enroll live passkey on `with_passkey`.
    world
        .store
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: with_passkey,
                rp_id: "acme.example".to_owned(),
                credential_id: "cred-1".to_owned(),
                credential_json: serde_json::json!({ "k": 1 }),
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                label: "Phone".to_owned(),
                created_at: t0,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(t0),
        )
        .await
        .unwrap();

    // Post-import security events: sign out everywhere, change password, block+unblock.
    world
        .store
        .sign_out_everywhere(signed_out, t0)
        .await
        .unwrap();
    world
        .store
        .set_password(
            pw_changed,
            SecretString::new("$argon2id$new"),
            false,
            &Occasion::at(t0),
        )
        .await
        .unwrap();
    world
        .store
        .block_person(blocked_then_free, t0)
        .await
        .unwrap();
    world
        .store
        .unblock_person(blocked_then_free, t0)
        .await
        .unwrap();

    let try_exchange = async |person_id: Uuid, fp: &str| {
        world
            .store
            .exchange_older_session(ExchangeOlderSession {
                dpop_jkt: None,
                tenant_id: world.organization,
                place_id: world.organization,
                origin: SITE.to_owned(),
                client_id: "northwind-ios".to_owned(),
                client: ClientKind::App,
                sender_binding_hash: None,
                older: older(person_id, fp, t0),
                keys: ring.clone(),
                idle_ttl: Duration::days(7),
                lifetime: Duration::days(30),
                clock: Arc::new(clock.clone()),
            })
            .await
            .unwrap()
    };

    for (person_id, fp, expected) in [
        (staff_mfa, "fp-mfa", ExchangeRefusal::SecondFactorRequired),
        (with_totp, "fp-totp", ExchangeRefusal::SecondFactorRequired),
        (
            with_passkey,
            "fp-passkey",
            ExchangeRefusal::SecondFactorRequired,
        ),
        (signed_out, "fp-signout", ExchangeRefusal::SignedOutSince),
        (pw_changed, "fp-pw", ExchangeRefusal::SignedOutSince),
        (
            blocked_then_free,
            "fp-blocked",
            ExchangeRefusal::SignedOutSince,
        ),
    ] {
        assert!(
            matches!(try_exchange(person_id, fp).await, ExchangeOutcome::Refused(r) if r == expected),
            "{fp}: expected {expected:?}"
        );
    }

    // Exchange one live record before `finish_import`, then finish the move.
    let ok_before = try_exchange(still_ok, "fp-before-finish").await;
    assert!(matches!(ok_before, ExchangeOutcome::Exchanged(_)));

    world.store.finish_import().await.unwrap();

    // `finish_import` deleted `exchanged_session` rows and closed all further exchanges.
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.exchanged_session")
        .fetch_one(&world.database.superuser().await)
        .await
        .unwrap();
    assert_eq!(left, 0, "finish-import must clear exchanged_session");

    for fp in ["fp-before-finish", "fp-after-finish"] {
        assert!(matches!(
            try_exchange(still_ok, fp).await,
            ExchangeOutcome::Refused(ExchangeRefusal::ImportFinished)
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_bridge_four_calls_open_check_renew_close_and_respect_limits() {
    let world = World::start().await;
    let t0 = start_time();
    let reader = world.import_reader("legacy-reader", false, t0).await;
    let old = older(reader, "fp-legacy-192", t0);

    let open_req = OpenBridgeSession {
        tenant_id: world.organization,
        place_id: world.organization,
        origin: SITE.to_owned(),
        client_id: "northwind-1.9.2".to_owned(),
        older: old.clone(),
        idle_ttl: Duration::days(7),
        lifetime: Duration::days(30),
        now: t0,
    };

    // Call 1 (concurrent open for the same fingerprint): exactly one session created!
    let (a, b) = tokio::join!(
        world.store.open_bridge_session(open_req.clone()),
        world.store.open_bridge_session(open_req.clone())
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let sid = match (&a, &b) {
        (BridgeOpenOutcome::Opened(s1), BridgeOpenOutcome::Existing(s2))
        | (BridgeOpenOutcome::Existing(s1), BridgeOpenOutcome::Opened(s2)) => {
            assert_eq!(s1.id, s2.id);
            assert_eq!(s1.methods, [EXCHANGED_METHOD]);
            assert_eq!(s1.authenticated_at, old.authenticated_at);
            s1.id
        }
        other => panic!("expected one Opened and one Existing, got {other:?}"),
    };

    for changed in [
        OpenBridgeSession {
            origin: "https://other.example".to_owned(),
            ..open_req.clone()
        },
        OpenBridgeSession {
            place_id: Uuid::now_v7(),
            ..open_req.clone()
        },
        OpenBridgeSession {
            client_id: "other-app".to_owned(),
            ..open_req.clone()
        },
    ] {
        assert!(matches!(
            world.store.open_bridge_session(changed).await.unwrap(),
            BridgeOpenOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
        ));
    }
    assert!(matches!(
        world.store.open_bridge_session(open_req.clone()).await.unwrap(),
        BridgeOpenOutcome::Existing(session) if session.id == sid
    ));

    // Call 2 (check): live session visible.
    let live = world
        .store
        .check_bridge_session(world.organization, sid, t0 + Duration::hours(1))
        .await
        .unwrap()
        .expect("bridge session is live");
    assert_eq!(live.id, sid);

    // Call 3 (renew without refresh token): extends idle_expires_at, respects site/lock/expiry.
    let wrong_site = world
        .store
        .renew_bridge_session(RenewBridgeSession {
            tenant_id: world.organization,
            session_id: sid,
            origin: "https://other.example".to_owned(),
            idle_ttl: Duration::days(7),
            now: t0 + Duration::days(5),
        })
        .await
        .unwrap();
    assert!(matches!(
        wrong_site,
        BridgeRenewOutcome::Refused(RefreshRefusal::OtherSite)
    ));

    world
        .store
        .set_pin(reader, "hash", t0 + Duration::days(5))
        .await
        .unwrap();
    world
        .store
        .lock_screen(world.organization, reader, sid, t0 + Duration::days(5))
        .await
        .unwrap();
    let locked_err = world
        .store
        .renew_bridge_session(RenewBridgeSession {
            tenant_id: world.organization,
            session_id: sid,
            origin: SITE.to_owned(),
            idle_ttl: Duration::days(7),
            now: t0 + Duration::days(5),
        })
        .await;
    assert!(matches!(locked_err, Err(AuthError::SessionLocked)));
    let superuser = world.database.superuser().await;
    sqlx::query("UPDATE auth_reader.session SET locked_at = NULL WHERE id = $1")
        .bind(sid)
        .execute(&superuser)
        .await
        .unwrap();
    superuser.close().await;

    let day5 = t0 + Duration::days(5);
    let BridgeRenewOutcome::Renewed(renewed) = world
        .store
        .renew_bridge_session(RenewBridgeSession {
            tenant_id: world.organization,
            session_id: sid,
            origin: SITE.to_owned(),
            idle_ttl: Duration::days(7),
            now: day5,
        })
        .await
        .unwrap()
    else {
        panic!("expected renewal to succeed");
    };
    assert_eq!(renewed.idle_expires_at, day5 + Duration::days(7));
    assert_eq!(renewed.expires_at, t0 + Duration::days(30));

    // Past idle expiry -> refused `Expired`.
    let past_idle = world
        .store
        .renew_bridge_session(RenewBridgeSession {
            tenant_id: world.organization,
            session_id: sid,
            origin: SITE.to_owned(),
            idle_ttl: Duration::days(7),
            now: day5 + Duration::days(7) + Duration::seconds(1),
        })
        .await
        .unwrap();
    assert!(matches!(
        past_idle,
        BridgeRenewOutcome::Refused(RefreshRefusal::Expired)
    ));

    // Call 4 (close): closes session; check returns None; renew returns Closed; re-open with same
    // fingerprint is refused `AlreadyExchanged`.
    assert!(
        world
            .store
            .close_bridge_session(world.organization, sid, "legacy_logout", day5)
            .await
            .unwrap()
    );
    assert!(
        !world
            .store
            .close_bridge_session(world.organization, sid, "legacy_logout", day5)
            .await
            .unwrap()
    );
    assert!(
        world
            .store
            .check_bridge_session(world.organization, sid, day5)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        world
            .store
            .renew_bridge_session(RenewBridgeSession {
                tenant_id: world.organization,
                session_id: sid,
                origin: SITE.to_owned(),
                idle_ttl: Duration::days(7),
                now: day5,
            })
            .await
            .unwrap(),
        BridgeRenewOutcome::Refused(RefreshRefusal::Closed)
    ));
    assert!(matches!(
        world.store.open_bridge_session(open_req).await.unwrap(),
        BridgeOpenOutcome::Refused(ExchangeRefusal::AlreadyExchanged)
    ));

    // Member suspension also stops a live bridge session immediately.
    let reader2 = world.import_reader("legacy-suspended", false, t0).await;
    let BridgeOpenOutcome::Opened(s2) = world
        .store
        .open_bridge_session(OpenBridgeSession {
            tenant_id: world.organization,
            place_id: world.organization,
            origin: SITE.to_owned(),
            client_id: "northwind-1.9.2".to_owned(),
            older: older(reader2, "fp-legacy-suspended", t0),
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
            now: t0,
        })
        .await
        .unwrap()
    else {
        panic!("expected second bridge session to open");
    };
    world
        .store
        .suspend_member(ByServer, world.organization, s2.membership_id, t0)
        .await
        .unwrap();
    assert!(
        world
            .store
            .check_bridge_session(world.organization, s2.id, t0)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        world
            .store
            .renew_bridge_session(RenewBridgeSession {
                tenant_id: world.organization,
                session_id: s2.id,
                origin: SITE.to_owned(),
                idle_ttl: Duration::days(7),
                now: t0,
            })
            .await
            .unwrap(),
        BridgeRenewOutcome::Refused(RefreshRefusal::NotLive)
    ));
}
