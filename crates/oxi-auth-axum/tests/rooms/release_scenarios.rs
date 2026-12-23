//! End-to-end 0.2.0 acceptance scenarios on real PostgreSQL across HTTP routes and store ports.

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use chrono::Duration;
use oxi_auth_core::AuthError;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::invitation::{NewInvitation, new_invitation_token};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::{Member, NewMembership, StartingRole};
use oxi_auth_core::ports::{
    Actor, ByServer, ContactStore, CredentialStore, FactorStore, InvitationStore, MembershipStore,
    NewAssignment, PeopleStore, RoleHolder, RoleStore,
};
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use oxi_auth_core::rights::{Confirmation, Refusal};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, extract_cookie_pair, send_get, send_json, sign_in};

const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";
const EXT_ISSUER: &str = "https://idp.example";

/// Interactive session captured from `POST /v1/auth/login`, including its refresh cookie.
struct BrowserSession {
    bearer: String,
    session_id: String,
    cookie: String,
}

async fn login_with_cookie(
    app: &Router,
    tenant_id: Uuid,
    identifier: &str,
    password: &str,
) -> BrowserSession {
    let (st, headers, body) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": identifier,
            "password": password,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {body}");
    BrowserSession {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        session_id: body["session_id"].as_str().unwrap().to_owned(),
        cookie: extract_cookie_pair(&headers),
    }
}

async fn me_status(app: &Router, bearer: &str) -> StatusCode {
    let headers = [(AUTHORIZATION.as_str(), bearer)];
    send_get(app, "/v1/auth/me", &headers).await.0
}

async fn refresh_with_cookie(app: &Router, cookie: &str) -> (StatusCode, Value) {
    let headers = [(COOKIE.as_str(), cookie)];
    let (st, _, body) = send_json(app, "POST", "/v1/auth/refresh", &headers, json!({})).await;
    (st, body)
}

/// Helper holding two organizations (`org_a` and `org_b`). `env` stays last so its database drops
/// only after everything else.
struct TwoOrgs {
    org_a: Uuid,
    org_b: Uuid,
    branch_a: Uuid,
    alice_a: Member,
    bob_a: Member,
    bob_b: Member,
    env: TestEnv,
}

impl TwoOrgs {
    async fn open() -> Self {
        let env = TestEnv::start().await;
        let org_a = env.tenant("org-a").await;
        let org_b = env.tenant("org-b").await;
        let branch_a = env.place(org_a, org_a, "branch").await;
        let alice_a = env.alice(org_a).await;
        let bob_a = env.member(org_a, BOB, Some(PASSWORD), None, false).await;
        let bob_b = env
            .pg
            .add_member(
                bob_a.person_id,
                NewMembership {
                    tenant_id: org_b,
                    requires_second_factor: false,
                    role: None,
                },
                env.clock.now(),
            )
            .await
            .unwrap();
        Self {
            org_a,
            org_b,
            branch_a,
            alice_a,
            bob_a,
            bob_b,
            env,
        }
    }
}

/// Scenario (a): dismissal (`end_member`) immediately kills sessions only in that organization
/// without touching a second organization; re-hiring via a new invitation grants a clean login
/// and never revives the old session.
#[tokio::test]
async fn dismissal_kills_session_in_one_org_only_and_rehire_by_invitation_does_not_revive_old_session()
 {
    let scene = TwoOrgs::open().await;
    let app = &scene.env.app;
    let now = scene.env.clock.now();
    let role_a = scene.env.role(scene.org_a, &["resources:read"]).await;
    scene
        .env
        .give(&scene.bob_a, &["resources:read"], scene.branch_a)
        .await;

    let sess_a = login_with_cookie(app, scene.org_a, BOB, PASSWORD).await;
    let sess_b = login_with_cookie(app, scene.org_b, BOB, PASSWORD).await;
    assert_eq!(me_status(app, &sess_a.bearer).await, StatusCode::OK);
    assert_eq!(me_status(app, &sess_b.bearer).await, StatusCode::OK);

    // Dismiss Bob from org_a.
    scene
        .env
        .pg
        .end_member(ByServer, scene.org_a, scene.bob_a.membership_id, now)
        .await
        .unwrap();

    // org_a session dies immediately (both access token and refresh cookie).
    assert_eq!(
        me_status(app, &sess_a.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    let (st, _) = refresh_with_cookie(app, &sess_a.cookie).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // org_b session keeps working and refreshing cleanly.
    assert_eq!(me_status(app, &sess_b.bearer).await, StatusCode::OK);
    let (st, refreshed_b) = refresh_with_cookie(app, &sess_b.cookie).await;
    assert_eq!(st, StatusCode::OK, "{refreshed_b}");
    let fresh_bearer_b = format!("Bearer {}", refreshed_b["access_token"].as_str().unwrap());
    assert_eq!(me_status(app, &fresh_bearer_b).await, StatusCode::OK);

    // Re-hire Bob into org_a via a fresh invitation.
    let (_raw_token, token_hash) = new_invitation_token();
    let invite_at = scene.env.clock.now();
    scene
        .env
        .pg
        .invite(
            ByServer,
            NewInvitation {
                id: Uuid::now_v7(),
                tenant_id: scene.org_a,
                place_id: scene.branch_a,
                email: Email::parse(BOB).unwrap(),
                locale: Some("en".to_owned()),
                role_id: role_a,
                requires_second_factor: false,
                token_hash: token_hash.clone(),
                invited_by: scene.alice_a.membership_id,
                expires_at: invite_at + Duration::days(3),
            },
            invite_at,
        )
        .await
        .unwrap();
    let rehired = scene
        .env
        .pg
        .accept_invitation(scene.org_a, &token_hash, scene.bob_a.person_id, invite_at)
        .await
        .unwrap();
    assert_eq!(rehired.person_id, scene.bob_a.person_id);
    assert!(rehired.is_active());

    // Old org_a session MUST NOT revive after re-hire.
    assert_eq!(
        me_status(app, &sess_a.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    let (st, _) = refresh_with_cookie(app, &sess_a.cookie).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Fresh sign-in into org_a succeeds cleanly while org_b remains untouched.
    let new_sess_a = login_with_cookie(app, scene.org_a, BOB, PASSWORD).await;
    assert_eq!(me_status(app, &new_sess_a.bearer).await, StatusCode::OK);
    assert_eq!(me_status(app, &fresh_bearer_b).await, StatusCode::OK);
}

/// Scenario (b): logging out of one organization never touches sessions in another organization,
/// and neither a member nor an owner of `org_a` can revoke another person's session in `org_b`.
#[tokio::test]
async fn logout_and_revoke_session_in_one_org_do_not_affect_sessions_in_another_org() {
    let scene = TwoOrgs::open().await;
    let app = &scene.env.app;
    assert_eq!(scene.bob_a.person_id, scene.bob_b.person_id);
    let _carol = scene
        .env
        .member(scene.org_b, CAROL, Some(PASSWORD), None, false)
        .await;

    let alice_a = login_with_cookie(app, scene.org_a, ALICE, PASSWORD).await;
    let sess_a1 = login_with_cookie(app, scene.org_a, BOB, PASSWORD).await;
    let sess_a2 = login_with_cookie(app, scene.org_a, BOB, PASSWORD).await;
    let sess_b1 = login_with_cookie(app, scene.org_b, BOB, PASSWORD).await;
    let carol_b = login_with_cookie(app, scene.org_b, CAROL, PASSWORD).await;

    // 1. Revoke a specific sibling session (sess_a2) from sess_a1 inside org_a.
    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), sess_a1.bearer.as_str())],
        json!({ "session_id": sess_a2.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], true);
    assert_eq!(body["revoked_sessions"], 1);
    assert_eq!(
        me_status(app, &sess_a2.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_with_cookie(app, &sess_a2.cookie).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(me_status(app, &sess_a1.bearer).await, StatusCode::OK);
    assert_eq!(me_status(app, &sess_b1.bearer).await, StatusCode::OK);

    // 2. Trying to revoke another person's org_b session from org_a (even as an org_a owner with
    //    `auth.members.manage`) is a no-op (tenant isolation).
    for caller in [&sess_a1.bearer, &alice_a.bearer] {
        let (st, _, body) = send_json(
            app,
            "POST",
            "/v1/auth/logout",
            &[(AUTHORIZATION.as_str(), caller.as_str())],
            json!({ "session_id": carol_b.session_id }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["revoked"], false);
        assert_eq!(body["revoked_sessions"], 0);
    }
    assert_eq!(me_status(app, &carol_b.bearer).await, StatusCode::OK);

    // 3. Logging out of sess_a1 closes org_a without affecting org_b.
    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), sess_a1.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], true);
    assert_eq!(
        me_status(app, &sess_a1.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_with_cookie(app, &sess_a1.cookie).await.0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(me_status(app, &sess_b1.bearer).await, StatusCode::OK);
    let (st, refreshed_b) = refresh_with_cookie(app, &sess_b1.cookie).await;
    assert_eq!(st, StatusCode::OK, "{refreshed_b}");
}

/// Scenario (c): last-owner protection holds consistently across `suspend_member`, `end_member`,
/// `block_person`, owner-role revocation, and when other owners are blocked or temporary.
#[tokio::test]
async fn last_owner_guard_holds_across_suspend_end_block_and_role_revocation() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let tenant = env.tenant("guarded-org").await;
    let alice = env.alice(tenant).await;
    let alice_sess = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    // Sole permanent owner Alice cannot be suspended, ended, or demote herself.
    assert!(matches!(
        env.pg
            .suspend_member(ByServer, tenant, alice.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));
    assert!(matches!(
        env.pg
            .end_member(ByServer, tenant, alice.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));
    let alice_owner_row = env
        .pg
        .rights_of(tenant, alice.person_id, vec![tenant], now)
        .await
        .unwrap()
        .rows
        .assignments
        .into_iter()
        .find(|assignment| assignment.role.is_owner)
        .unwrap()
        .id;
    let alice_actor = Actor {
        person_id: alice.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let self_demote = env
        .pg
        .revoke_assignment(tenant, alice_actor, alice_owner_row)
        .await;
    assert!(
        matches!(self_demote, Err(AuthError::Refused(Refusal::OwnRights))),
        "{self_demote:?}"
    );
    assert_eq!(
        me_status(&env.app, &alice_sess.bearer).await,
        StatusCode::OK
    );

    // Add permanent owner Bob and temporary owner Carol (expires in 1 day).
    let bob = env
        .member(
            tenant,
            BOB,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let bob_sess = sign_in(&env.app, tenant, BOB, PASSWORD).await;
    let carol = env.member(tenant, CAROL, Some(PASSWORD), None, false).await;
    let owner_role_id = env
        .pg
        .roles_of(tenant)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.is_owner)
        .unwrap()
        .id;
    env.pg
        .assign_role(
            tenant,
            alice_actor,
            NewAssignment {
                holder: RoleHolder::Member(carol.membership_id),
                role_id: owner_role_id,
                place_id: tenant,
                expires_at: Some(now + Duration::days(1)),
            },
        )
        .await
        .unwrap();

    // Blocking Bob ends his HTTP session immediately; Bob stays a blocked owner and does NOT
    // count as a working owner for Alice.
    env.pg.block_person(bob.person_id, now).await.unwrap();
    assert_eq!(
        me_status(&env.app, &bob_sess.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(matches!(
        env.pg
            .suspend_member(ByServer, tenant, alice.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));
    assert!(matches!(
        env.pg
            .end_member(ByServer, tenant, alice.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));
    let carol_actor = Actor {
        person_id: carol.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let demote_by_temp = env
        .pg
        .revoke_assignment(tenant, carol_actor, alice_owner_row)
        .await;
    assert!(
        matches!(demote_by_temp, Err(AuthError::Refused(Refusal::LastOwner))),
        "{demote_by_temp:?}"
    );

    // Emergency block of Alice too: her session dies, and while both permanent owners are blocked,
    // one can be suspended but the very last permanent owner (Bob) still cannot be suspended/ended.
    env.pg.block_person(alice.person_id, now).await.unwrap();
    assert_eq!(
        me_status(&env.app, &alice_sess.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    env.pg
        .suspend_member(ByServer, tenant, alice.membership_id, now)
        .await
        .unwrap();
    assert!(matches!(
        env.pg
            .suspend_member(ByServer, tenant, bob.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));
    assert!(matches!(
        env.pg
            .end_member(ByServer, tenant, bob.membership_id, now)
            .await,
        Err(AuthError::LastOwnerGuard)
    ));

    // Unblocking Bob restores him as an active owner who can sign in again.
    env.pg.unblock_person(bob.person_id, now).await.unwrap();
    let bob_back = sign_in(&env.app, tenant, BOB, PASSWORD).await;
    assert_eq!(me_status(&env.app, &bob_back.bearer).await, StatusCode::OK);
}

/// Scenario (d): unified `keep_a_way_in` rule ensures a person can never lose their last viable
/// sign-in method across verified contacts, external identities, password/passkey-only state, and
/// concurrent removals.
#[tokio::test]
async fn keep_a_way_in_holds_across_contacts_external_identities_and_password_only() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let occasion = Occasion::at(now);
    let tenant = env.tenant("ways-in").await;
    let bob = env.member(tenant, BOB, Some(PASSWORD), None, false).await;

    // Add an unproved email alongside Bob's sole proved email + password.
    let unproved = env
        .pg
        .add_contact(
            bob.person_id,
            &Contact::from(Email::parse("bob-unverified@example.test").unwrap()),
            now,
        )
        .await
        .unwrap();
    let main_contact = env
        .pg
        .contacts_of(bob.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.verified_at.is_some())
        .unwrap();

    // Removing the unproved email is allowed, while removing the sole proved email is refused even
    // though Bob has a password (a password alone cannot sign in without a proved address).
    assert_eq!(
        env.pg
            .remove_contact(
                bob.person_id,
                unproved.id,
                RemovalProof::default(),
                &occasion
            )
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    assert!(matches!(
        env.pg
            .remove_contact(
                bob.person_id,
                main_contact.id,
                RemovalProof::default(),
                &occasion
            )
            .await,
        Err(AuthError::LastAuthMethodGuard)
    ));
    let sess = sign_in(&env.app, tenant, BOB, PASSWORD).await;
    assert_eq!(me_status(&env.app, &sess.bearer).await, StatusCode::OK);

    // Also attach a passkey: a password + passkey STILL do not replace a proved address or
    // external sign-in identity.
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: bob.person_id,
                rp_id: "localhost".to_owned(),
                credential_id: "cred-1".to_owned(),
                credential_json: json!({}),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
                label: "Security key".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &occasion,
        )
        .await
        .unwrap();
    assert!(matches!(
        env.pg
            .remove_contact(
                bob.person_id,
                main_contact.id,
                RemovalProof::default(),
                &occasion
            )
            .await,
        Err(AuthError::LastAuthMethodGuard)
    ));

    // Link an external identity -> removing the sole proved contact now succeeds (fresh contact),
    // and unlinking that sole external identity is now refused with LastAuthMethodGuard.
    let account = ExternalAccount {
        provider_kind: OAuthProviderKind::GenericOidc,
        issuer: EXT_ISSUER.to_owned(),
        subject: "bob-ext-1".to_owned(),
    };
    let bob_here = PersonHere {
        person_id: bob.person_id,
        tenant_id: tenant,
        session: None,
    };
    env.pg
        .link_external(bob_here, &account, &occasion)
        .await
        .unwrap();
    assert_eq!(
        env.pg
            .remove_contact(
                bob.person_id,
                main_contact.id,
                RemovalProof::default(),
                &occasion
            )
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    assert!(matches!(
        env.pg
            .unlink_external(
                bob_here,
                EXT_ISSUER,
                "bob-ext-1",
                RemovalProof::default(),
                &occasion
            )
            .await,
        Err(AuthError::LastAuthMethodGuard)
    ));

    // Add and confirm a second proved email, then race removing the email vs unlinking the
    // external account: person-row locking ensures exactly one succeeds and one hits
    // LastAuthMethodGuard.
    let second = env
        .pg
        .add_contact(
            bob.person_id,
            &Contact::from(Email::parse("bob2@example.test").unwrap()),
            now,
        )
        .await
        .unwrap();
    env.pg
        .confirm_contact(bob.person_id, second.id, &occasion)
        .await
        .unwrap();
    let (removed_contact, unlinked_ext) = tokio::join!(
        env.pg
            .remove_contact(bob.person_id, second.id, RemovalProof::default(), &occasion),
        env.pg.unlink_external(
            bob_here,
            EXT_ISSUER,
            "bob-ext-1",
            RemovalProof::default(),
            &occasion
        ),
    );
    let refused = match (removed_contact, unlinked_ext) {
        (Ok(RemovalOutcome::Removed), Err(err)) | (Err(err), Ok(RemovalOutcome::Removed)) => err,
        both => panic!("expected exactly one removal to succeed and one to fail: {both:?}"),
    };
    assert!(
        matches!(refused, AuthError::LastAuthMethodGuard),
        "{refused:?}"
    );
}
