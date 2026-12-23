//! Pre-0.2.0 concurrent invariants torture suite on real PostgreSQL 19 + Valkey 9:
//! synchronizes 10–16 parallel tasks via `tokio::sync::Barrier` on 16-connection PG pools so
//! every race genuinely contends inside PostgreSQL rather than queuing in the client pool:
//! 1. Parallel removal of the last two auth methods (`DELETE /v1/auth/contacts/{id}` x16,
//!    `remove_contact` vs `unlink_external` x12, sole email with password+passkey x10):
//!    `LastAuthMethodGuard` never leaves a person with zero sign-in methods.
//! 2. Parallel removal of the last two/three permanent owners (`revoke_assignment` vs
//!    `suspend_member` vs `end_member` x12 across rounds): `last_owner` invariant never breaks.
//! 3. Parallel redemption of the same 128-bit `recovery_code` (10x `/totp/recovery` + 10x
//!    `/mfa/complete` across 10 challenges): strictly 1 success, 9 refusals, 0 double-use.
//! 4. Parallel single-use redemptions (10x `totp/confirm` on `mfa-enroll+jwt`, 10x
//!    `email-otp/verify`, 10x `recovery/password`, 10x `invitation/accept` across 10 people and
//!    same person): strictly 1 success, 0x500, 0 duplicate rows in PostgreSQL.

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::Duration;
use oxi_auth_core::AuthError;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::guessing::{GuessLimits, MAX_FAILURES_IN_A_ROW};
use oxi_auth_core::invitation::{NewInvitation, hash_invitation_token};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::{NewContact, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    Actor, ByServer, ContactStore, CredentialStore, FactorStore, InvitationStore, MembershipStore,
    PeopleStore, RoleActor, RoleStore, SessionStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use oxi_auth_core::rights::{Confirmation, MembershipStatus, PersonStatus, Refusal};
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::totp::TotpSecret;
use serde_json::{Value, json};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use uuid::Uuid;

async fn join_all<F, T>(futs: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = JoinSet::new();
    for fut in futs {
        set.spawn(fut);
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        out.push(res.expect("concurrent task panicked"));
    }
    out
}

use crate::support::{
    ALICE, EnvOptions, LimitStore, PASSWORD, TestEnv, code_in, letter_to, send_json, sign_in,
    totp_code,
};

/// Build a 16+16 PG-connection test environment with generous rate limits so 10–16 concurrent
/// requests truly contend inside PostgreSQL instead of stopping at HTTP rate limiters.
async fn torture_env() -> (Router, TestEnv) {
    let env = TestEnv::start_with(EnvOptions {
        tenant_connections: 16,
        identity_connections: 16,
        limits: LimitStore::SharedValkey,
    })
    .await;
    let wide = RateLimitPolicy::new(500, 60).unwrap();
    let app = env.app_with(|b| {
        b.mfa_rate_limit(wide)
            .network_requests(wide)
            .network_failures(wide)
            .password_limits(GuessLimits::new(wide, wide, wide, MAX_FAILURES_IN_A_ROW).unwrap())
            .second_factor_limits(
                GuessLimits::new(wide, wide, wide, MAX_FAILURES_IN_A_ROW).unwrap(),
            )
            .sign_in_rules(SignInRules {
                email_code_counts: false,
                ..SignInRules::default()
            })
    });
    (app, env)
}

#[tokio::test]
async fn concurrent_last_auth_method_removal_never_leaves_person_without_sign_in() {
    let (app, env) = torture_env().await;
    let tenant = env.tenant("race-last-method").await;
    let now = env.clock.now();
    let occasion = Occasion::at(now);

    // 1. Person with TWO proved email contacts (NO external identity): 16 parallel HTTP DELETEs
    //    (8 targeting email_1, 8 targeting email_2) synchronized via Barrier(16).
    let alice = env.alice(tenant).await;
    let email_1 = env
        .pg
        .contacts_of(alice.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.verified_at.is_some())
        .unwrap();
    let email_2_raw = Contact::from(Email::parse("alice-backup@example.test").unwrap());
    let email_2_added = env
        .pg
        .add_contact(alice.person_id, &email_2_raw, now)
        .await
        .unwrap();
    let email_2 = env
        .pg
        .confirm_contact(alice.person_id, email_2_added.id, &occasion)
        .await
        .unwrap();
    assert_eq!(env.pg.contacts_of(alice.person_id).await.unwrap().len(), 2);

    let alice_session = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let barrier = Arc::new(Barrier::new(16));
    let tasks = (0..16).map(|i| {
        let app = app.clone();
        let bearer = alice_session.bearer.clone();
        let target_id = if i % 2 == 0 { email_1.id } else { email_2.id };
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "DELETE",
                &format!("/v1/auth/contacts/{target_id}"),
                &[(AUTHORIZATION.as_str(), bearer.as_str())],
                Value::Null,
            )
            .await;
            (st, body)
        }
    });
    let results = join_all(tasks).await;
    let deleted = results
        .iter()
        .filter(|(st, _)| *st == StatusCode::NO_CONTENT)
        .count();
    let server_errs = results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    let guard_or_missing = results
        .iter()
        .filter(|(st, body)| {
            (*st == StatusCode::CONFLICT && body["error"] == "last_auth_method_guard")
                || (*st == StatusCode::NOT_FOUND && body["error"] == "not_found")
        })
        .count();
    assert_eq!(deleted, 1, "strictly 1 email may be deleted: {results:?}");
    assert_eq!(server_errs, 0, "zero 5xx permitted: {results:?}");
    assert_eq!(deleted + guard_or_missing, 16, "{results:?}");

    let remaining = env.pg.contacts_of(alice.person_id).await.unwrap();
    assert_eq!(remaining.len(), 1, "strictly 1 proved contact must survive");
    assert!(remaining[0].verified_at.is_some());
    assert!(
        remaining[0].is_primary,
        "surviving contact must be promoted to primary"
    );

    // 2. Person with 1 proved email + 1 linked external identity: 12 parallel removals
    //    (6 HTTP DELETE contact + 6 `unlink_external`), synchronized via Barrier(12).
    let bob = env
        .member(tenant, "bob-race@example.test", Some(PASSWORD), None, false)
        .await;
    let bob_email = env
        .pg
        .contacts_of(bob.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.verified_at.is_some())
        .unwrap();
    let bob_account = ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: "bob-race-google-sub".to_owned(),
    };
    let bob_who = PersonHere {
        person_id: bob.person_id,
        tenant_id: tenant,
        session: None,
    };
    env.pg
        .link_external(bob_who, &bob_account, &occasion)
        .await
        .unwrap();

    let bob_session = sign_in(&app, tenant, "bob-race@example.test", PASSWORD).await;
    let barrier = Arc::new(Barrier::new(12));
    let contact_tasks = (0..6).map(|_| {
        let app = app.clone();
        let bearer = bob_session.bearer.clone();
        let contact_id = bob_email.id;
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "DELETE",
                &format!("/v1/auth/contacts/{contact_id}"),
                &[(AUTHORIZATION.as_str(), bearer.as_str())],
                Value::Null,
            )
            .await;
            assert!(!st.is_server_error(), "unexpected 5xx: {st} {body}");
            st == StatusCode::NO_CONTENT
        }
    });
    let external_tasks = (0..6).map(|_| {
        let pg = env.pg.clone();
        let issuer = bob_account.issuer.clone();
        let subject = bob_account.subject.clone();
        let occ = occasion.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            match pg
                .unlink_external(bob_who, &issuer, &subject, RemovalProof::default(), &occ)
                .await
            {
                Ok(RemovalOutcome::Removed) => true,
                Ok(RemovalOutcome::Scheduled { .. }) => {
                    panic!("fresh external identity should be removed immediately")
                }
                Err(AuthError::LastAuthMethodGuard | AuthError::NotFound(_)) => false,
                Err(other) => panic!("unexpected unlink_external error: {other:?}"),
            }
        }
    });
    let (contact_wins, ext_wins) = tokio::join!(join_all(contact_tasks), join_all(external_tasks));
    let total_wins =
        contact_wins.iter().filter(|w| **w).count() + ext_wins.iter().filter(|w| **w).count();
    assert_eq!(
        total_wins, 1,
        "strictly 1 of contact vs external identity may be removed (contacts={contact_wins:?}, ext={ext_wins:?})"
    );
    let bob_contacts_left = env.pg.contacts_of(bob.person_id).await.unwrap();
    if bob_contacts_left.is_empty() {
        // Contact was removed -> external identity MUST still exist and refuse unlinking now!
        let err = env
            .pg
            .unlink_external(
                bob_who,
                &bob_account.issuer,
                &bob_account.subject,
                RemovalProof::default(),
                &occasion,
            )
            .await;
        assert!(
            matches!(err, Err(AuthError::LastAuthMethodGuard)),
            "{err:?}"
        );
    } else {
        // External was removed -> proved email MUST still exist and refuse removal now!
        assert_eq!(bob_contacts_left.len(), 1);
        let err = env
            .pg
            .remove_contact(
                bob.person_id,
                bob_email.id,
                RemovalProof::default(),
                &occasion,
            )
            .await;
        assert!(
            matches!(err, Err(AuthError::LastAuthMethodGuard)),
            "{err:?}"
        );
    }

    // 3. Person with 1 proved email + password + active passkey (NO external identity):
    //    10 parallel DELETEs MUST ALL fail with 409 `last_auth_method_guard`.
    let charlie = env
        .member(
            tenant,
            "charlie-race@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    let charlie_email = env
        .pg
        .contacts_of(charlie.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.verified_at.is_some())
        .unwrap();
    let charlie_session = sign_in(&app, tenant, "charlie-race@example.test", PASSWORD).await;
    // Register a passkey directly so Charlie has password + passkey + 1 email.
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: charlie.person_id,
                rp_id: "localhost".to_owned(),
                credential_id: "charlie-race-pk-1".to_owned(),
                credential_json: json!({ "stub": true }),
                sign_count: 1,
                backup_eligible: false,
                backup_state: false,
                label: "Key".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &occasion,
        )
        .await
        .unwrap();
    let charlie_pid = charlie.person_id;
    let charlie_cid = charlie_email.id;
    let barrier = Arc::new(Barrier::new(10));
    let charlie_tasks = (0..10).map(|_| {
        let pg = env.pg.clone();
        let occ = occasion.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            pg.remove_contact(charlie_pid, charlie_cid, RemovalProof::default(), &occ)
                .await
        }
    });
    let charlie_results = join_all(charlie_tasks).await;
    assert!(
        charlie_results
            .iter()
            .all(|r| matches!(r, Err(AuthError::LastAuthMethodGuard))),
        "sole proved email must never be deleted even with password+passkey: {charlie_results:?}"
    );
    assert_eq!(
        env.pg.contacts_of(charlie.person_id).await.unwrap().len(),
        1
    );
    assert!(!charlie_session.bearer.is_empty());
}

#[tokio::test]
async fn concurrent_last_owner_removal_never_leaves_organization_without_owner() {
    let (_app, env) = torture_env().await;
    let now = env.clock.now();

    // Helper: fetch the permanent owner `role_assignment.id` of a member.
    let owner_assignment_id = async |tenant: Uuid, person_id: Uuid| -> Uuid {
        let held = env
            .pg
            .rights_of(tenant, person_id, vec![tenant], now)
            .await
            .unwrap();
        held.rows
            .assignments
            .iter()
            .find(|row| {
                row.role.is_owner && row.term.expires_at.is_none() && row.term.revoked_at.is_none()
            })
            .expect("permanent owner assignment")
            .id
    };

    // Helper: count active permanent owners among the given candidates in PostgreSQL.
    let count_active_permanent_owners = async |tenant: Uuid, people: &[Uuid]| -> usize {
        let mut count = 0;
        for &person_id in people {
            let held = env
                .pg
                .rights_of(tenant, person_id, vec![tenant], now)
                .await
                .unwrap();
            let is_active = held.rows.membership == MembershipStatus::Active
                && held.rows.person == PersonStatus::Active;
            let is_perm_owner = is_active
                && held.rows.assignments.iter().any(|row| {
                    row.role.is_owner
                        && row.term.expires_at.is_none()
                        && row.term.revoked_at.is_none()
                });
            if is_perm_owner {
                count += 1;
            }
        }
        count
    };

    fn allowed_owner_race_err(err: &AuthError) -> bool {
        matches!(
            err,
            AuthError::LastOwnerGuard
                | AuthError::Refused(
                    Refusal::LastOwner | Refusal::ActorInactive | Refusal::OnlyOwner
                )
                | AuthError::Denied(_)
                | AuthError::NotFound(_)
                | AuthError::Busy
        )
    }

    // 1. Two permanent owners (Alice & Bob) racing 12 parallel tasks:
    //    revoke_assignment (Alice->Bob x3, Bob->Alice x3) + suspend_member (Bob x3, Alice x3).
    {
        let tenant = env.tenant("race-2-owners").await;
        let alice = env.alice(tenant).await;
        let bob = env
            .member(
                tenant,
                "bob-owner@example.test",
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;
        let a_alice = owner_assignment_id(tenant, alice.person_id).await;
        let a_bob = owner_assignment_id(tenant, bob.person_id).await;
        let alice_actor = RoleActor::Person(Actor {
            person_id: alice.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        });
        let bob_actor = RoleActor::Person(Actor {
            person_id: bob.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        });

        let alice_mid = alice.membership_id;
        let bob_mid = bob.membership_id;
        let barrier = Arc::new(Barrier::new(12));
        let mut futs = Vec::with_capacity(12);
        for i in 0..12 {
            let pg = env.pg.clone();
            let barrier = Arc::clone(&barrier);
            futs.push(async move {
                barrier.wait().await;
                let res = match i % 4 {
                    0 => pg
                        .revoke_assignment(tenant, alice_actor, a_bob)
                        .await
                        .map(|_| ()),
                    1 => pg
                        .revoke_assignment(tenant, bob_actor, a_alice)
                        .await
                        .map(|_| ()),
                    2 => pg.suspend_member(ByServer, tenant, bob_mid, now).await,
                    _ => pg.suspend_member(ByServer, tenant, alice_mid, now).await,
                };
                if let Err(ref err) = res {
                    assert!(
                        allowed_owner_race_err(err),
                        "unexpected error in 2-owner race (slot {i}): {err:?}"
                    );
                }
                res.is_ok()
            });
        }
        let _ = join_all(futs).await;

        let alive = count_active_permanent_owners(tenant, &[alice.person_id, bob.person_id]).await;
        assert!(
            alive >= 1,
            "organization MUST keep >= 1 active permanent owner after 12-way race, found {alive}"
        );

        // If exactly 1 active permanent owner survived, attempting `end_member` on them MUST fail!
        for member in [&alice, &bob] {
            let held = env
                .pg
                .rights_of(tenant, member.person_id, vec![tenant], now)
                .await
                .unwrap();
            let is_active = held.rows.membership == MembershipStatus::Active
                && held.rows.person == PersonStatus::Active;
            let still_perm = is_active
                && held.rows.assignments.iter().any(|r| {
                    r.role.is_owner && r.term.expires_at.is_none() && r.term.revoked_at.is_none()
                });
            if still_perm && alive == 1 {
                let err = env
                    .pg
                    .end_member(ByServer, tenant, member.membership_id, now)
                    .await;
                assert!(
                    matches!(err, Err(AuthError::LastOwnerGuard)),
                    "sole surviving owner must reject end_member: {err:?}"
                );
            }
        }
    }

    // 2. Three permanent owners across 3 fresh organizations: 12-way storm combining
    //    `revoke_assignment`, `suspend_member`, and `end_member` across all 3 owners simultaneously!
    for round in 0..3 {
        let tenant = env.tenant(&format!("race-3-owners-{round}")).await;
        let a = env
            .member(
                tenant,
                &format!("o1-{round}@example.test"),
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;
        let b = env
            .member(
                tenant,
                &format!("o2-{round}@example.test"),
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;
        let c = env
            .member(
                tenant,
                &format!("o3-{round}@example.test"),
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;
        let aa = owner_assignment_id(tenant, a.person_id).await;
        let ab = owner_assignment_id(tenant, b.person_id).await;
        let ac = owner_assignment_id(tenant, c.person_id).await;
        let actor_a = RoleActor::Person(Actor {
            person_id: a.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        });
        let actor_b = RoleActor::Person(Actor {
            person_id: b.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        });
        let actor_c = RoleActor::Person(Actor {
            person_id: c.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        });

        let (am, bm, cm) = (a.membership_id, b.membership_id, c.membership_id);
        let barrier = Arc::new(Barrier::new(12));
        let mut futs = Vec::with_capacity(12);
        for slot in 0..12 {
            let pg = env.pg.clone();
            let barrier = Arc::clone(&barrier);
            futs.push(async move {
                barrier.wait().await;
                let res = match slot {
                    0 => pg.revoke_assignment(tenant, actor_a, ab).await.map(|_| ()),
                    1 => pg.revoke_assignment(tenant, actor_a, ac).await.map(|_| ()),
                    2 => pg.revoke_assignment(tenant, actor_b, aa).await.map(|_| ()),
                    3 => pg.revoke_assignment(tenant, actor_b, ac).await.map(|_| ()),
                    4 => pg.revoke_assignment(tenant, actor_c, aa).await.map(|_| ()),
                    5 => pg.revoke_assignment(tenant, actor_c, ab).await.map(|_| ()),
                    6 => pg.end_member(ByServer, tenant, am, now).await,
                    7 => pg.end_member(ByServer, tenant, bm, now).await,
                    8 => pg.end_member(ByServer, tenant, cm, now).await,
                    9 => pg.suspend_member(ByServer, tenant, am, now).await,
                    10 => pg.suspend_member(ByServer, tenant, bm, now).await,
                    _ => pg.suspend_member(ByServer, tenant, cm, now).await,
                };
                if let Err(ref err) = res {
                    assert!(
                        allowed_owner_race_err(err),
                        "unexpected error in 3-owner round {round} slot {slot}: {err:?}"
                    );
                }
            });
        }
        join_all(futs).await;

        let alive =
            count_active_permanent_owners(tenant, &[a.person_id, b.person_id, c.person_id]).await;
        assert!(
            alive >= 1,
            "round {round}: organization MUST keep >= 1 active permanent owner after 12-way storm, found {alive}"
        );
    }
}

#[tokio::test]
async fn concurrent_recovery_code_redemption_allows_strictly_one() {
    let (app, env) = torture_env().await;
    let tenant = env.tenant("race-recovery-code").await;
    let alice = env.alice(tenant).await;
    let session = sign_in(&app, tenant, ALICE, PASSWORD).await;

    // Enroll TOTP and capture the 10 plaintext recovery codes.
    let (st, _, staged) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), session.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let recovery_codes: Vec<String> = staged["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 10);

    let (st, _, confirmed) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), session.bearer.as_str())],
        json!({
            "enrollment_id": staged["enrollment_id"].as_str().unwrap(),
            "code": totp_code(&env, &secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{confirmed}");

    // 1. 10x concurrent `POST /v1/auth/totp/recovery` with the EXACT SAME `recovery_codes[0]`.
    let barrier = Arc::new(Barrier::new(10));
    let code_0 = recovery_codes[0].clone();
    let tasks = (0..10).map(|_| {
        let app = app.clone();
        let bearer = session.bearer.clone();
        let code = code_0.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/totp/recovery",
                &[(AUTHORIZATION.as_str(), bearer.as_str())],
                json!({ "recovery_code": code }),
            )
            .await;
            (st, body)
        }
    });
    let results = join_all(tasks).await;
    let ok_rows: Vec<&Value> = results
        .iter()
        .filter(|(st, _)| *st == StatusCode::OK)
        .map(|(_, b)| b)
        .collect();
    let refused = results
        .iter()
        .filter(|(st, b)| *st == StatusCode::UNAUTHORIZED && b["error"] == "invalid_recovery_code")
        .count();
    let server_errs = results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    assert_eq!(ok_rows.len(), 1, "strictly 1 recovery win: {results:?}");
    assert_eq!(ok_rows[0]["remaining_recovery_codes"], 9);
    assert_eq!(refused, 9, "strictly 9 invalid_recovery_code: {results:?}");
    assert_eq!(server_errs, 0);
    assert_eq!(
        env.pg
            .get_active_totp(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .recovery_code_hashes
            .len(),
        9
    );

    // 2. 10x concurrent `POST /v1/auth/mfa/complete` across 10 distinct `mfa_challenge_id`s
    //    all racing to spend the EXACT SAME `recovery_codes[1]`.
    let mut challenge_ids = Vec::with_capacity(10);
    for _ in 0..10 {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        challenge_ids.push(body["mfa_challenge_id"].as_str().unwrap().to_owned());
    }

    let barrier = Arc::new(Barrier::new(10));
    let code_1 = recovery_codes[1].clone();
    let mfa_tasks = challenge_ids.into_iter().map(|cid| {
        let app = app.clone();
        let code = code_1.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/mfa/complete",
                &[],
                json!({ "mfa_challenge_id": cid, "recovery_code": code }),
            )
            .await;
            (st, body)
        }
    });
    let mfa_results = join_all(mfa_tasks).await;
    let mfa_wins = mfa_results
        .iter()
        .filter(|(st, b)| *st == StatusCode::OK && b["access_token"].as_str().is_some())
        .count();
    let mfa_refused = mfa_results
        .iter()
        .filter(|(st, b)| *st == StatusCode::UNAUTHORIZED && b["error"] == "invalid_recovery_code")
        .count();
    let mfa_5xx = mfa_results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    assert_eq!(mfa_wins, 1, "strictly 1 mfa/complete win: {mfa_results:?}");
    assert_eq!(mfa_refused, 9, "strictly 9 refused: {mfa_results:?}");
    assert_eq!(mfa_5xx, 0);
    assert_eq!(
        env.pg
            .get_active_totp(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .recovery_code_hashes
            .len(),
        8
    );
}

#[tokio::test]
async fn concurrent_single_use_totp_confirm_email_otp_password_reset_and_invitation_accept() {
    let (app, env) = torture_env().await;
    let tenant = env.tenant("race-single-use").await;
    let now = env.clock.now();

    // 1. 10x concurrent `POST /v1/auth/totp/confirm` on the SAME `totp_pending` using
    //    a mandatory `mfa-enroll+jwt` session token: strictly 1 win, 0x500, 1 active TOTP, 1 session!
    let strict_owner = env
        .member(
            tenant,
            "strict-race@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            true,
        )
        .await;
    let (st, _, login_202) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": "strict-race@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{login_202}");
    let enroll_bearer = format!("Bearer {}", login_202["enrollment_token"].as_str().unwrap());

    let (st, _, staged) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), enroll_bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let enrollment_id = staged["enrollment_id"].as_str().unwrap().to_owned();
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let live_code = totp_code(&env, &secret);

    let barrier = Arc::new(Barrier::new(10));
    let confirm_tasks = (0..10).map(|_| {
        let app = app.clone();
        let bearer = enroll_bearer.clone();
        let eid = enrollment_id.clone();
        let code = live_code.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/totp/confirm",
                &[(AUTHORIZATION.as_str(), bearer.as_str())],
                json!({ "enrollment_id": eid, "code": code }),
            )
            .await;
            (st, body)
        }
    });
    let confirm_results = join_all(confirm_tasks).await;
    let confirm_wins = confirm_results
        .iter()
        .filter(|(st, b)| *st == StatusCode::OK && b["session"]["access_token"].as_str().is_some())
        .count();
    let confirm_5xx = confirm_results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    assert_eq!(
        confirm_wins, 1,
        "strictly 1 totp/confirm win: {confirm_results:?}"
    );
    assert_eq!(confirm_5xx, 0, "zero 5xx permitted: {confirm_results:?}");
    let active_totp = env
        .pg
        .get_active_totp(strict_owner.person_id)
        .await
        .unwrap()
        .expect("active TOTP row created");
    assert_eq!(active_totp.credential_version, 1);
    assert!(
        env.pg
            .get_pending_totp(
                strict_owner.person_id,
                Uuid::parse_str(&enrollment_id).unwrap(),
                now
            )
            .await
            .unwrap()
            .is_none(),
        "totp_pending row must be consumed"
    );
    let open_sessions = env
        .pg
        .revoke_sessions_of(strict_owner.person_id, "verify_single_session", now)
        .await
        .unwrap();
    assert_eq!(
        open_sessions, 1,
        "strictly 1 interactive session must be created from mfa-enroll+jwt"
    );

    // 2. 10x concurrent `POST /v1/auth/email-otp/verify` on the SAME `(challenge_id, code)`:
    //    strictly 1 returns `200 OK` with `recovery_token`, 9 fail with `401`, 0x500.
    let (st, _, otp_start) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": tenant,
            "email": "strict-race@example.test",
            "purpose": "account_recovery",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{otp_start}");
    let otp_cid = otp_start["challenge_id"].as_str().unwrap().to_owned();
    let otp_code = code_in(&letter_to(&env, "strict-race@example.test").await);

    let barrier = Arc::new(Barrier::new(10));
    let otp_tasks = (0..10).map(|_| {
        let app = app.clone();
        let cid = otp_cid.clone();
        let code = otp_code.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/email-otp/verify",
                &[],
                json!({
                    "challenge_id": cid,
                    "purpose": "account_recovery",
                    "code": code,
                }),
            )
            .await;
            (st, body)
        }
    });
    let otp_results = join_all(otp_tasks).await;
    let otp_wins: Vec<&Value> = otp_results
        .iter()
        .filter(|(st, _)| *st == StatusCode::OK)
        .map(|(_, b)| b)
        .collect();
    let otp_refused = otp_results
        .iter()
        .filter(|(st, b)| *st == StatusCode::UNAUTHORIZED && b["error"] == "invalid_email_otp")
        .count();
    let otp_5xx = otp_results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    assert_eq!(
        otp_wins.len(),
        1,
        "strictly 1 email-otp win: {otp_results:?}"
    );
    assert_eq!(
        otp_refused, 9,
        "strictly 9 email-otp refusals: {otp_results:?}"
    );
    assert_eq!(otp_5xx, 0);
    let recovery_token = otp_wins[0]["recovery_token"].as_str().unwrap().to_owned();

    // 3. 10x concurrent `POST /v1/auth/recovery/password` on that SAME `recovery_token`:
    //    strictly 1 returns `204 No Content`, 9 return `401 invalid_recovery_token`, 0x500,
    //    and `security_epoch` increments strictly by 1.
    let epoch_before = env
        .pg
        .find_person(strict_owner.person_id)
        .await
        .unwrap()
        .unwrap()
        .security_epoch;
    let barrier = Arc::new(Barrier::new(10));
    let reset_tasks = (0..10).map(|i| {
        let app = app.clone();
        let tok = recovery_token.clone();
        let new_pw = format!("fresh-mountain-pine-passphrase-race-{i}!");
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/recovery/password",
                &[],
                json!({ "recovery_token": tok, "new_password": new_pw }),
            )
            .await;
            (st, body)
        }
    });
    let reset_results = join_all(reset_tasks).await;
    let reset_wins = reset_results
        .iter()
        .filter(|(st, _)| *st == StatusCode::NO_CONTENT)
        .count();
    let reset_refused = reset_results
        .iter()
        .filter(|(st, b)| *st == StatusCode::UNAUTHORIZED && b["error"] == "invalid_recovery_token")
        .count();
    let reset_5xx = reset_results
        .iter()
        .filter(|(st, _)| st.is_server_error())
        .count();
    assert_eq!(
        reset_wins, 1,
        "strictly 1 password_reset win: {reset_results:?}"
    );
    assert_eq!(
        reset_refused, 9,
        "strictly 9 invalid_recovery_token: {reset_results:?}"
    );
    assert_eq!(reset_5xx, 0);
    let epoch_after = env
        .pg
        .find_person(strict_owner.person_id)
        .await
        .unwrap()
        .unwrap()
        .security_epoch;
    assert_eq!(
        epoch_after,
        epoch_before + 1,
        "security_epoch must advance strictly once"
    );

    // 4. 10x concurrent `accept_invitation` on ONE single-use invitation across 10 DIFFERENT people:
    //    strictly 1 succeeds, 9 fail with `AccessDenied`, 0x500, 0 duplicate memberships!
    let role_id = env.role(tenant, &["resources:read"]).await;
    let mut invitees = Vec::with_capacity(10);
    for i in 0..10 {
        let email = Email::parse(&format!("invitee-race-{i}@example.test")).unwrap();
        let person = env
            .pg
            .create_person(
                NewPerson {
                    contacts: vec![NewContact::unverified(Contact::from(email))],
                    ..NewPerson::default()
                },
                now,
            )
            .await
            .unwrap();
        invitees.push(person.id);
    }
    let invite_token = "single-use-invite-token-race-01";
    let invite_hash = hash_invitation_token(invite_token);
    env.pg
        .invite(
            ByServer,
            NewInvitation {
                id: Uuid::now_v7(),
                tenant_id: tenant,
                place_id: tenant,
                email: Email::parse("target-invitee@example.test").unwrap(),
                locale: None,
                role_id,
                requires_second_factor: false,
                token_hash: invite_hash.clone(),
                invited_by: strict_owner.membership_id,
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .await
        .unwrap();

    let barrier = Arc::new(Barrier::new(10));
    let inv_tasks = invitees.iter().copied().map(|person_id| {
        let pg = env.pg.clone();
        let hash = invite_hash.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            pg.accept_invitation(tenant, &hash, person_id, now).await
        }
    });
    let inv_results = join_all(inv_tasks).await;
    let inv_wins = inv_results.iter().filter(|r| r.is_ok()).count();
    let inv_denied = inv_results
        .iter()
        .filter(|r| matches!(r, Err(AuthError::AccessDenied(_))))
        .count();
    assert_eq!(inv_wins, 1, "strictly 1 invitation win: {inv_results:?}");
    assert_eq!(
        inv_denied, 9,
        "strictly 9 invitation refusals: {inv_results:?}"
    );
    assert!(
        env.pg
            .open_invitations(tenant, now)
            .await
            .unwrap()
            .is_empty(),
        "spent invitation must disappear from open_invitations"
    );
    let members = env.pg.members_page(tenant, None, 100).await.unwrap();
    let admitted_invitees = members
        .iter()
        .filter(|m| invitees.contains(&m.person_id))
        .count();
    assert_eq!(
        admitted_invitees, 1,
        "strictly 1 of the 10 invitees may become a member in PG"
    );

    // 5. 10x concurrent `accept_invitation` by the SAME person on a second single-use invitation:
    //    strictly 1 succeeds, 9 fail cleanly, 1 membership row in PG.
    let solo_person = env
        .pg
        .create_person(NewPerson::default(), now)
        .await
        .unwrap();
    let invite_token_2 = "single-use-invite-token-race-02";
    let invite_hash_2 = hash_invitation_token(invite_token_2);
    env.pg
        .invite(
            ByServer,
            NewInvitation {
                id: Uuid::now_v7(),
                tenant_id: tenant,
                place_id: tenant,
                email: Email::parse("solo-invitee@example.test").unwrap(),
                locale: None,
                role_id,
                requires_second_factor: false,
                token_hash: invite_hash_2.clone(),
                invited_by: strict_owner.membership_id,
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .await
        .unwrap();
    let solo_id = solo_person.id;
    let barrier = Arc::new(Barrier::new(10));
    let same_person_tasks = (0..10).map(|_| {
        let pg = env.pg.clone();
        let hash = invite_hash_2.clone();
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            pg.accept_invitation(tenant, &hash, solo_id, now).await
        }
    });
    let solo_results = join_all(same_person_tasks).await;
    let solo_wins = solo_results.iter().filter(|r| r.is_ok()).count();
    let solo_refused = solo_results
        .iter()
        .filter(|r| matches!(r, Err(AuthError::AccessDenied(_) | AuthError::Conflict(_))))
        .count();
    assert_eq!(solo_wins, 1, "strictly 1 solo accept win: {solo_results:?}");
    assert_eq!(
        solo_refused, 9,
        "strictly 9 solo refusals: {solo_results:?}"
    );
    assert_eq!(
        env.pg.memberships_of(solo_person.id).await.unwrap().len(),
        1
    );
}
