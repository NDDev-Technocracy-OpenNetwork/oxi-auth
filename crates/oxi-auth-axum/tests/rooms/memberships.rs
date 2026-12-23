//! Members of an organization.

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use oxi_auth_core::AuthError;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::{Member, NewMembership, StartingRole};
use oxi_auth_core::ports::{ByServer, MembershipStore, PeopleStore};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, sign_in};

#[tokio::test]
async fn last_owner_of_an_organization_stays() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;

    let refused = |result: Result<(), AuthError>| {
        assert!(
            matches!(result, Err(AuthError::LastOwnerGuard)),
            "{result:?}"
        );
    };
    let id = alice.membership_id;
    refused(env.pg.suspend_member(ByServer, tenant, id, now).await);
    refused(env.pg.end_member(ByServer, tenant, id, now).await);

    // Of two owners who send each other away at the same moment one stays.
    let bob = env
        .member(
            tenant,
            "bob@example.test",
            None,
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let (first, second) = tokio::join!(
        env.pg.end_member(ByServer, tenant, id, now),
        env.pg
            .suspend_member(ByServer, tenant, bob.membership_id, now),
    );
    assert!(first.is_ok() != second.is_ok(), "{first:?} {second:?}");
}

/// One person at two organizations: what happens at one of them does not reach the other.
#[tokio::test]
async fn organizations_do_not_touch_each_other() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let at_a = env.alice(a).await;
    env.member(
        a,
        "owner@example.test",
        None,
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;
    let membership = NewMembership {
        tenant_id: b,
        requires_second_factor: false,
        role: None,
    };
    let at_b = env
        .pg
        .add_member(at_a.person_id, membership.clone(), env.clock.now())
        .await
        .unwrap();
    assert_eq!(at_a.person_id, at_b.person_id);
    let again = env
        .pg
        .add_member(at_a.person_id, membership, env.clock.now())
        .await;
    assert!(matches!(again, Err(AuthError::Conflict(_))), "{again:?}");

    let session_a = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let session_b = sign_in(&env.app, b, ALICE, PASSWORD).await;
    let status = async |bearer: &str| {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        send_get(&env.app, "/v1/auth/me", &headers).await.0
    };
    assert_eq!(status(&session_a.bearer).await, StatusCode::OK);
    env.pg
        .end_member(ByServer, a, at_a.membership_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(status(&session_a.bearer).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&session_b.bearer).await, StatusCode::OK);

    // An operation of A does not find the membership in B.
    let foreign = env
        .pg
        .end_member(ByServer, a, at_b.membership_id, env.clock.now())
        .await;
    assert!(
        matches!(foreign, Err(AuthError::NotFound(_))),
        "{foreign:?}"
    );
}

#[tokio::test]
async fn blocked_person_is_out_everywhere_until_unblocked() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let active = async || {
        let member = env.pg.find_member(tenant, alice.person_id).await.unwrap();
        member.is_some_and(|member| Member::is_active(&member))
    };
    env.pg.block_person(alice.person_id, now).await.unwrap();
    assert!(!active().await);
    env.pg.unblock_person(alice.person_id, now).await.unwrap();
    assert!(active().await);
    let nobody = env.pg.block_person(Uuid::now_v7(), now).await;
    assert!(matches!(nobody, Err(AuthError::NotFound(_))), "{nobody:?}");
}

#[tokio::test]
async fn member_who_left_comes_back_with_a_new_start() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let bob = env
        .member(
            tenant,
            "bob@example.test",
            None,
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    env.pg
        .end_member(ByServer, tenant, bob.membership_id, now)
        .await
        .unwrap();
    let resumed = env
        .pg
        .resume_member(ByServer, tenant, bob.membership_id, now)
        .await;
    assert!(
        matches!(resumed, Err(AuthError::NotFound(_))),
        "{resumed:?}"
    );

    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: true,
        role: None,
    };
    let back = env
        .pg
        .add_member(bob.person_id, membership, now)
        .await
        .unwrap();
    assert!(back.is_active() && back.requires_second_factor);
    assert_eq!(back.membership_id, bob.membership_id);
    assert!(
        back.session_epoch > bob.session_epoch,
        "old sessions stay closed"
    );
}

/// A visitor who left only a name, or a reader of a public site, exists without any organization.
#[tokio::test]
async fn person_without_a_membership_is_not_a_member() {
    let env = TestEnv::start().await;
    let now = env.clock.now();
    let tenant = env.tenant("tenant-a").await;
    let bob = env.person("Bob").await;

    let known = env.pg.find_person(bob.id).await.unwrap().unwrap();
    assert_eq!(known.display_name.as_deref(), Some("Bob"));
    assert!(known.name_confirmed_at.is_some());
    assert!(env.pg.find_member(tenant, bob.id).await.unwrap().is_none());

    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: false,
        role: None,
    };
    env.pg.add_member(bob.id, membership, now).await.unwrap();
    let member = env.pg.find_member(tenant, bob.id).await.unwrap().unwrap();
    assert_eq!(member.display_name.as_deref(), Some("Bob"));
    assert!(member.is_active());
}
