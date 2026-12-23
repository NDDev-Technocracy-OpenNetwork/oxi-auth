//! HTTP routes for joining two records of one person and undoing a merge.

mod confirmation;

use std::collections::BTreeSet;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use oxi_auth_axum::DPOP_HEADER;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::dpop::{DpopMode, compute_ath};
use oxi_auth_core::merge::{AllowMerges, DynMergePolicy};
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, AuditStore, KeyActor, MembershipStore, MergeAgreement, MergeAsker, MergeOrder,
    MergeStore, NewKeyRequest, NewService, ServiceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::auth;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{PASSWORD, TestEnv, enroll_totp, send_get, send_json, sign_in, totp_code};

pub(super) const PLAN: &str = "/v1/auth/merges/plan";
pub(super) const CONFIRMATION: &str = "/v1/auth/merges/confirmation";
pub(super) const MERGES: &str = "/v1/auth/merges";

fn bearer_raw(bearer: &str) -> &str {
    bearer.strip_prefix("Bearer ").unwrap()
}

pub(super) async fn post(
    app: &Router,
    path: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Value) {
    let (st, _, resp) =
        send_json(app, "POST", path, &[(AUTHORIZATION.as_str(), bearer)], body).await;
    (st, resp)
}

async fn get(app: &Router, path: &str, bearer: &str) -> (StatusCode, Value) {
    let (st, _, resp) = send_get(app, path, &[(AUTHORIZATION.as_str(), bearer)]).await;
    (st, resp)
}

#[tokio::test]
async fn person_merges_and_separates_own_records_with_two_fresh_sessions() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-self").await;
    let kept = env
        .member(org, "kept-self@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-self@example.test", Some(PASSWORD), None, false)
        .await;

    let s_kept = sign_in(&env.app, org, "kept-self@example.test", PASSWORD).await;
    let s_gone = sign_in(&env.app, org, "gone-self@example.test", PASSWORD).await;

    let (st, plan) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": bearer_raw(&s_gone.bearer),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["kept"], json!(kept.person_id));
    assert_eq!(plan["gone"], json!(gone.person_id));
    assert_eq!(plan["status"], "active");
    assert_eq!(plan["entrances_moved"], 1);
    assert_eq!(plan["organizations"], json!([org]));
    assert_eq!(plan["other_organizations"], 0);
    assert!(plan.get("confirmation_needed").is_none());
    let fingerprint = plan["fingerprint"].as_str().unwrap().to_owned();

    let (st, merged) = post(
        &env.app,
        MERGES,
        &s_kept.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fingerprint,
            "second_access_token": bearer_raw(&s_gone.bearer),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");
    let merge_id = merged["id"].as_str().unwrap().to_owned();
    assert_eq!(merged["kept"], json!(kept.person_id));
    assert_eq!(merged["gone"], json!(gone.person_id));
    assert_eq!(merged["organizations"], json!([org]));
    assert_eq!(merged["other_organizations"], 0);

    // `gone`'s session is dead immediately; `kept`'s session continues working.
    let (st, _) = get(&env.app, "/v1/auth/me", &s_gone.bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = get(&env.app, "/v1/auth/me", &s_kept.bearer).await;
    assert_eq!(st, StatusCode::OK);

    // Person sees their own merge in `GET /v1/auth/merges`.
    let (st, list) = get(&env.app, MERGES, &s_kept.bearer).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(list["merges"].as_array().unwrap().len(), 1);
    assert_eq!(list["merges"][0]["id"], merge_id);
    assert!(list["merges"][0].get("undone_at").is_none());

    // Plan and execute separation from the kept session.
    let sep_plan_path = format!("/v1/auth/merges/{merge_id}/separation/plan");
    let sep_path = format!("/v1/auth/merges/{merge_id}/separation");
    let (st, sep_plan) = post(&env.app, &sep_plan_path, &s_kept.bearer, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{sep_plan}");
    assert_eq!(sep_plan["merge_id"], merge_id);
    assert_eq!(sep_plan["gone_cannot_sign_in"], false);
    assert_eq!(sep_plan["organizations"], json!([org]));
    assert_eq!(sep_plan["other_organizations"], 0);

    let sep_fp = sep_plan["fingerprint"].as_str().unwrap().to_owned();
    let (st, separated) = post(
        &env.app,
        &sep_path,
        &s_kept.bearer,
        json!({ "fingerprint": sep_fp }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{separated}");
    assert_eq!(separated["merge_id"], merge_id);

    // Both sessions are closed by separation, and `gone` can sign in again.
    let (st, _) = get(&env.app, "/v1/auth/me", &s_kept.bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let s_gone_again = sign_in(&env.app, org, "gone-self@example.test", PASSWORD).await;
    let (st, _) = get(&env.app, "/v1/auth/me", &s_gone_again.bearer).await;
    assert_eq!(st, StatusCode::OK);

    // Re-authenticated `kept` sees `undone_at` populated in their own history.
    let s_kept_again = sign_in(&env.app, org, "kept-self@example.test", PASSWORD).await;
    let (st, list) = get(&env.app, MERGES, &s_kept_again.bearer).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert!(list["merges"][0]["undone_at"].is_string());
}

#[tokio::test]
async fn themself_requires_two_fresh_sessions_and_hides_unknown_records() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-fresh").await;
    let kept = env
        .member(org, "kept-f@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-f@example.test", Some(PASSWORD), None, false)
        .await;
    let s_kept = sign_in(&env.app, org, "kept-f@example.test", PASSWORD).await;

    // Missing second token gives `403 proof_needed` identically for an existing person and an
    // unknown UUID (no existence leak).
    let (st_real, body_real) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    let (st_unknown, body_unknown) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({ "kept": kept.person_id, "gone": Uuid::now_v7() }),
    )
    .await;
    assert_eq!(st_real, StatusCode::FORBIDDEN);
    assert_eq!(st_unknown, StatusCode::FORBIDDEN);
    assert_eq!(body_real["error"], "proof_needed");
    assert_eq!(body_real, body_unknown);

    // Merging a record into itself is refused with `409 not_possible`.
    let (st, body) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({ "kept": kept.person_id, "gone": kept.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "not_possible");

    // M2M service token is rejected both in `Authorization` and in `second_access_token`.
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "svc-merge".to_owned(),
                name: "Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_key = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_key_bearer = format!("Bearer {}", svc_key.key.text.expose_secret());
    let (st, _, tok) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), svc_key_bearer.as_str())],
        json!({ "audience": "oxi-api" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tok}");
    let svc_raw = tok["access_token"].as_str().unwrap();
    let svc_bearer = format!("Bearer {svc_raw}");
    let (st, body) = post(
        &env.app,
        PLAN,
        &svc_bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "interactive_principal_required");
    let (st, body) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": svc_raw,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "interactive_principal_required");

    // Stale second session fails `require_fresh_step_up` while the first session is fresh.
    let s_gone_stale = sign_in(&env.app, org, "gone-f@example.test", PASSWORD).await;
    env.clock.advance(Duration::minutes(6));
    let s_kept_fresh = sign_in(&env.app, org, "kept-f@example.test", PASSWORD).await;
    let (st, body) = post(
        &env.app,
        PLAN,
        &s_kept_fresh.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": bearer_raw(&s_gone_stale.bearer),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "step_up_required");

    // Stale first session also fails `require_fresh_step_up`.
    let s_gone_fresh = sign_in(&env.app, org, "gone-f@example.test", PASSWORD).await;
    let (st, body) = post(
        &env.app,
        PLAN,
        &s_kept.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": bearer_raw(&s_gone_fresh.bearer),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "step_up_required");
}

#[tokio::test]
async fn administrator_sees_only_own_organization_and_refusal_audit_hides_others() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (env.tenant("org-a").await, env.tenant("org-b").await);
    let owner = env
        .member(
            org_a,
            "owner@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    env.pg
        .add_member(
            owner.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    let clerk = env
        .member(org_a, "clerk@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&clerk, &[auth::MEMBERS_MANAGE], org_a).await;

    let _ordinary = env
        .member(org_a, "plain@example.test", Some(PASSWORD), None, false)
        .await;
    let kept = env
        .member(
            org_a,
            "kept-admin@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    let gone = env
        .member(
            org_a,
            "gone-admin@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.pg
        .add_member(
            gone.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    // Stale owner receives `step_up_required` identically for real and unknown UUIDs.
    let s_owner_stale = sign_in(&env.app, org_a, "owner@example.test", PASSWORD).await;
    env.clock.advance(Duration::minutes(6));
    let (st_real, b_real) = post(
        &env.app,
        PLAN,
        &s_owner_stale.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    let (st_unk, b_unk) = post(
        &env.app,
        PLAN,
        &s_owner_stale.bearer,
        json!({ "kept": Uuid::now_v7(), "gone": Uuid::now_v7() }),
    )
    .await;
    assert_eq!(st_real, StatusCode::FORBIDDEN);
    assert_eq!(b_real["error"], "step_up_required");
    assert_eq!((st_real, b_real), (st_unk, b_unk));

    // Clerk (manages `org_a`, NOT `org_b`) gets identical `rights_missing` for `gone` (in `org_b`)
    // and for an unknown UUID.
    let s_clerk = sign_in(&env.app, org_a, "clerk@example.test", PASSWORD).await;
    let (st_foreign, b_foreign) = post(
        &env.app,
        PLAN,
        &s_clerk.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    let (st_missing, b_missing) = post(
        &env.app,
        PLAN,
        &s_clerk.bearer,
        json!({ "kept": kept.person_id, "gone": Uuid::now_v7() }),
    )
    .await;
    assert_eq!(st_foreign, StatusCode::FORBIDDEN);
    assert_eq!(b_foreign["error"], "rights_missing");
    assert_eq!((st_foreign, b_foreign), (st_missing, b_missing));

    // Audit log in `org_a` recorded ONLY `rights_missing` (from `for_caller().code()`), never
    // `no_rights_in` and never `org_b`.
    env.pg.settle_refusals().await;
    let records = env
        .pg
        .read_audit(
            org_a,
            AuditQuery {
                about: AuditAbout::DoneBy(clerk.person_id),
                places: None,
                include_placeless: false,
                action: None,
                since: None,
                until: None,
                before: None,
                limit: 50,
            },
        )
        .await
        .unwrap();
    let refused: Vec<_> = records
        .iter()
        .filter(|entry| entry.action == "auth.member_records_joined" && entry.result == "refused")
        .collect();
    assert_eq!(refused.len(), 2, "{records:?}");
    for entry in refused {
        assert_eq!(entry.reason.as_deref(), Some("rights_missing"));
        let serialized = serde_json::to_string(entry).unwrap();
        assert!(!serialized.contains("no_rights_in"), "{serialized}");
        assert!(!serialized.contains(&org_b.to_string()), "{serialized}");
    }

    // Fresh owner (in `org_a` and `org_b`) plans and executes from `org_a`: sees `org_a` and
    // `other_organizations = 1`, never `org_b`'s UUID.
    let s_owner = sign_in(&env.app, org_a, "owner@example.test", PASSWORD).await;
    let (st, plan) = post(
        &env.app,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["organizations"], json!([org_a]));
    assert_eq!(plan["other_organizations"], 1);
    assert!(!plan.to_string().contains(&org_b.to_string()), "{plan}");

    let fp = plan["fingerprint"].as_str().unwrap().to_owned();
    let (st, merged) = post(
        &env.app,
        MERGES,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id, "fingerprint": fp }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");
    assert_eq!(merged["organizations"], json!([org_a]));
    assert_eq!(merged["other_organizations"], 1);
    let merge_id = merged["id"].as_str().unwrap().to_owned();

    // `GET /v1/auth/merges?person=...`:
    // - `owner` sees the merge,
    // - `clerk` cannot separate it (involves `org_b`) -> empty list, same as for an unknown UUID,
    // - `ordinary` (non-admin) gets `403 rights_missing`.
    let (st, list_owner) = get(
        &env.app,
        &format!("{MERGES}?person={}", kept.person_id),
        &s_owner.bearer,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_owner}");
    assert_eq!(list_owner["merges"].as_array().unwrap().len(), 1);
    assert_eq!(list_owner["merges"][0]["id"], merge_id);

    let (st_c1, list_clerk) = get(
        &env.app,
        &format!("{MERGES}?person={}", kept.person_id),
        &s_clerk.bearer,
    )
    .await;
    let (st_c2, list_unknown) = get(
        &env.app,
        &format!("{MERGES}?person={}", Uuid::now_v7()),
        &s_clerk.bearer,
    )
    .await;
    assert_eq!(
        (st_c1, list_clerk),
        (StatusCode::OK, json!({ "merges": [] }))
    );
    assert_eq!(
        (st_c2, list_unknown),
        (StatusCode::OK, json!({ "merges": [] }))
    );

    let s_ordinary = sign_in(&env.app, org_a, "plain@example.test", PASSWORD).await;
    let (st, body) = get(
        &env.app,
        &format!("{MERGES}?person={}", kept.person_id),
        &s_ordinary.bearer,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "rights_missing");

    // Separation plan: clerk gets identical `rights_missing` for the real merge and an unknown id.
    let (st_r, b_r) = post(
        &env.app,
        &format!("/v1/auth/merges/{merge_id}/separation/plan"),
        &s_clerk.bearer,
        json!({}),
    )
    .await;
    let (st_u, b_u) = post(
        &env.app,
        &format!("/v1/auth/merges/{}/separation/plan", Uuid::now_v7()),
        &s_clerk.bearer,
        json!({}),
    )
    .await;
    assert_eq!(st_r, StatusCode::FORBIDDEN);
    assert_eq!(b_r["error"], "rights_missing");
    assert_eq!((st_r, b_r), (st_u, b_u));

    // The person themself cannot undo an administrator-performed merge.
    let s_kept = sign_in(&env.app, org_a, "kept-admin@example.test", PASSWORD).await;
    let (st, body) = post(
        &env.app,
        &format!("/v1/auth/merges/{merge_id}/separation/plan"),
        &s_kept.bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "administrator_needed");

    // Owner separates and sees only `org_a` + `other_organizations = 1`.
    let (st, sep_plan) = post(
        &env.app,
        &format!("/v1/auth/merges/{merge_id}/separation/plan"),
        &s_owner.bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sep_plan}");
    assert_eq!(sep_plan["organizations"], json!([org_a]));
    assert_eq!(sep_plan["other_organizations"], 1);
    assert!(!sep_plan.to_string().contains(&org_b.to_string()));

    let (st, sep) = post(
        &env.app,
        &format!("/v1/auth/merges/{merge_id}/separation"),
        &s_owner.bearer,
        json!({ "fingerprint": sep_plan["fingerprint"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sep}");
    assert_eq!(sep["organizations"], json!([org_a]));
    assert_eq!(sep["other_organizations"], 1);
}

#[tokio::test]
async fn administrator_cannot_bypass_target_org_second_factor_from_open_org() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (
        env.tenant("org-open-a").await,
        env.tenant("org-2fa-b").await,
    );
    // Admin has `requires_second_factor = false` in `org_a`, `true` in `org_b`, and no MFA yet.
    let owner = env
        .member(
            org_a,
            "owner-xorg@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    env.pg
        .add_member(
            owner.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: true,
                role: Some(StartingRole::OwnerByServer),
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    let kept = env
        .member(org_a, "kept-xorg@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org_a, "gone-xorg@example.test", Some(PASSWORD), None, false)
        .await;
    env.pg
        .add_member(
            gone.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    // Create a second pair already merged across `org_a` + `org_b` via Operator so we can also test
    // `GET /v1/auth/merges`, `separation/plan`, and `separation`.
    let kept2 = env
        .member(
            org_a,
            "kept2-xorg@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    let gone2 = env
        .member(
            org_a,
            "gone2-xorg@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.pg
        .add_member(
            gone2.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();
    let policy = DynMergePolicy::new_box(AllowMerges);
    let oxi_auth_order = MergeOrder {
        kept: kept2.person_id,
        gone: gone2.person_id,
        by: MergeAsker::Operator {
            key: Uuid::now_v7(),
        },
    };
    let judged = env
        .pg
        .plan_merge(oxi_auth_order.clone(), &policy)
        .await
        .unwrap();
    let existing_merge = env
        .pg
        .merge(
            oxi_auth_order,
            MergeAgreement {
                shown: judged.draft().fingerprint().clone(),
                consents: Vec::new(),
                undo_for: Duration::days(30),
            },
            &policy,
        )
        .await
        .unwrap();
    let existing_id = existing_merge.record.id;

    // Sign into `org_a` with password only (no MFA).
    let s_pwd = sign_in(&env.app, org_a, "owner-xorg@example.test", PASSWORD).await;

    // Every operation touching `org_b` must fail with `403 step_up_required`.
    let (st, body) = post(
        &env.app,
        PLAN,
        &s_pwd.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "plan: {body}");
    assert_eq!(body["error"], "step_up_required");

    let (st, body) = post(
        &env.app,
        MERGES,
        &s_pwd.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": "unused-fp",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "execute: {body}");
    assert_eq!(body["error"], "step_up_required");

    let (st, body) = get(
        &env.app,
        &format!("{MERGES}?person={}", kept2.person_id),
        &s_pwd.bearer,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "list: {body}");
    assert_eq!(body["error"], "step_up_required");

    let (st, body) = post(
        &env.app,
        &format!("/v1/auth/merges/{existing_id}/separation/plan"),
        &s_pwd.bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "sep plan: {body}");
    assert_eq!(body["error"], "step_up_required");

    let (st, body) = post(
        &env.app,
        &format!("/v1/auth/merges/{existing_id}/separation"),
        &s_pwd.bearer,
        json!({ "fingerprint": "unused-fp" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "sep execute: {body}");
    assert_eq!(body["error"], "step_up_required");

    // Once the admin enrolls TOTP and signs in with verified 2FA, every operation succeeds.
    let (secret, _) = enroll_totp(&env, &s_pwd.bearer).await;
    env.clock.advance(Duration::seconds(31));
    let (st, _, challenge) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org_a,
            "identifier": "owner-xorg@example.test",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{challenge}");
    let (st, _, mfa_login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"],
            "method": "totp",
            "code": totp_code(&env, &secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{mfa_login}");
    let mfa_bearer = format!("Bearer {}", mfa_login["access_token"].as_str().unwrap());

    let (st, plan) = post(
        &env.app,
        PLAN,
        &mfa_bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    let (st, merged) = post(
        &env.app,
        MERGES,
        &mfa_bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": plan["fingerprint"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");

    let (st, listed) = get(
        &env.app,
        &format!("{MERGES}?person={}", kept2.person_id),
        &mfa_bearer,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{listed}");
    assert_eq!(listed["merges"].as_array().unwrap().len(), 1);

    let (st, sep_plan) = post(
        &env.app,
        &format!("/v1/auth/merges/{existing_id}/separation/plan"),
        &mfa_bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sep_plan}");
    let (st, sep) = post(
        &env.app,
        &format!("/v1/auth/merges/{existing_id}/separation"),
        &mfa_bearer,
        json!({ "fingerprint": sep_plan["fingerprint"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sep}");
}

#[tokio::test]
async fn merge_endpoints_enforce_rate_limit() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-rl").await;
    let _plain = env
        .member(org, "plain-rl@example.test", Some(PASSWORD), None, false)
        .await;
    let s_plain = sign_in(&env.app, org, "plain-rl@example.test", PASSWORD).await;
    let app = env.app_with(|b| b.network_requests(RateLimitPolicy::new(5, 60).unwrap()));
    let fake_id = Uuid::now_v7();
    let endpoints = [
        (
            "POST",
            PLAN.to_owned(),
            json!({ "kept": Uuid::now_v7(), "gone": Uuid::now_v7() }),
        ),
        (
            "POST",
            MERGES.to_owned(),
            json!({ "kept": Uuid::now_v7(), "gone": Uuid::now_v7(), "fingerprint": "fp" }),
        ),
        (
            "GET",
            format!("{MERGES}?person={}", Uuid::now_v7()),
            Value::Null,
        ),
        (
            "POST",
            format!("/v1/auth/merges/{fake_id}/separation/plan"),
            json!({}),
        ),
        (
            "POST",
            format!("/v1/auth/merges/{fake_id}/separation"),
            json!({ "fingerprint": "fp" }),
        ),
    ];

    // Pass 1: one call to each of the 5 endpoints exhausts the 5-request budget (proving every
    // endpoint increments the bucket).
    for (method, path, body) in &endpoints {
        let (st, body_resp) = if *method == "GET" {
            get(&app, path, &s_plain.bearer).await
        } else {
            post(&app, path, &s_plain.bearer, body.clone()).await
        };
        assert_eq!(st, StatusCode::FORBIDDEN, "{method} {path}: {body_resp}");
    }

    // Pass 2: every one of the 5 endpoints now enforces the exhausted limit with `429`.
    for (method, path, body) in &endpoints {
        let (st, body_resp) = if *method == "GET" {
            get(&app, path, &s_plain.bearer).await
        } else {
            post(&app, path, &s_plain.bearer, body.clone()).await
        };
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "{method} {path}: {body_resp}"
        );
        assert_eq!(body_resp["error"], "rate_limited");
    }
}

fn merge_dpop_proof(
    key: &SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    iat: DateTime<Utc>,
    access_token: Option<&str>,
) -> String {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()),
        }
    });
    let mut payload = json!({
        "htm": htm,
        "htu": htu,
        "jti": jti,
        "iat": iat.timestamp(),
    });
    if let Some(tok) = access_token {
        payload["ath"] = json!(compute_ath(tok));
    }
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

#[tokio::test]
async fn dpop_bound_second_access_token_is_rejected_on_self_merge_endpoints() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-merge-dpop").await;
    let kept = env
        .member(org, "kept-dpop@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-dpop@example.test", Some(PASSWORD), None, false)
        .await;

    let app_opt = env.app_with(|b| b.dpop_mode(DpopMode::Optional));
    let now = env.clock.now();
    let origin = "https://auth.example.test";

    // `kept` signs in with unbound Bearer; `gone` signs in with a DPoP-bound token.
    let kept_bearer = sign_in(&app_opt, org, "kept-dpop@example.test", PASSWORD).await;
    let gone_key = SigningKey::from_bytes(&[0x91; 32]);
    let gone_login_proof = merge_dpop_proof(
        &gone_key,
        "POST",
        &format!("{origin}/v1/auth/login"),
        "jti-merge-gone-login",
        now,
        None,
    );
    let (st, _, gone_dpop_login) = send_json(
        &app_opt,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, gone_login_proof.as_str())],
        json!({
            "tenant_id": org,
            "identifier": "gone-dpop@example.test",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{gone_dpop_login}");
    assert_eq!(gone_dpop_login["token_type"], "DPoP");
    let gone_dpop_token = gone_dpop_login["access_token"].as_str().unwrap();

    // Submitting `gone`'s DPoP-bound token as `second_access_token` is refused on both plan and
    // execute with 401 invalid_dpop_proof and RFC 9449 WWW-Authenticate header.
    for (path, body) in [
        (
            PLAN,
            json!({
                "kept": kept.person_id,
                "gone": gone.person_id,
                "second_access_token": gone_dpop_token,
            }),
        ),
        (
            MERGES,
            json!({
                "kept": kept.person_id,
                "gone": gone.person_id,
                "fingerprint": "a".repeat(64),
                "second_access_token": gone_dpop_token,
            }),
        ),
    ] {
        let (st, hdrs, err) = send_json(
            &app_opt,
            "POST",
            path,
            &[(AUTHORIZATION.as_str(), kept_bearer.bearer.as_str())],
            body,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path}: {err}");
        assert_eq!(err["error"], "invalid_dpop_proof", "{path}: {err}");
        assert_eq!(
            hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
            Some("DPoP error=\"invalid_dpop_proof\""),
            "{path}: missing RFC 9449 WWW-Authenticate"
        );
    }

    // Even when the primary caller uses DPoP, a DPoP-bound `second_access_token` is still refused.
    let kept_key = SigningKey::from_bytes(&[0x92; 32]);
    let kept_login_proof = merge_dpop_proof(
        &kept_key,
        "POST",
        &format!("{origin}/v1/auth/login"),
        "jti-merge-kept-login",
        now,
        None,
    );
    let (st, _, kept_dpop_login) = send_json(
        &app_opt,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, kept_login_proof.as_str())],
        json!({
            "tenant_id": org,
            "identifier": "kept-dpop@example.test",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{kept_dpop_login}");
    let kept_dpop_token = kept_dpop_login["access_token"].as_str().unwrap();
    let plan_proof = merge_dpop_proof(
        &kept_key,
        "POST",
        &format!("{origin}{PLAN}"),
        "jti-merge-plan-1",
        now,
        Some(kept_dpop_token),
    );
    let (st, hdrs, err) = send_json(
        &app_opt,
        "POST",
        PLAN,
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {kept_dpop_token}")),
            (DPOP_HEADER, plan_proof.as_str()),
        ],
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": gone_dpop_token,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_eq!(
        hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
        Some("DPoP error=\"invalid_dpop_proof\"")
    );

    // An unbound Bearer `second_access_token` still works in DpopMode::Optional.
    let gone_bearer = sign_in(&app_opt, org, "gone-dpop@example.test", PASSWORD).await;
    let (st, plan) = post(
        &app_opt,
        PLAN,
        &kept_bearer.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": bearer_raw(&gone_bearer.bearer),
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "unbound second token in Optional: {plan}"
    );

    // Under DpopMode::Required, even a legacy unbound Bearer `second_access_token` is refused.
    let app_req = env.app_with(|b| b.dpop_mode(DpopMode::Required));
    let plan_req_proof = merge_dpop_proof(
        &kept_key,
        "POST",
        &format!("{origin}{PLAN}"),
        "jti-merge-plan-req-1",
        now,
        Some(kept_dpop_token),
    );
    let (st, hdrs, err) = send_json(
        &app_req,
        "POST",
        PLAN,
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {kept_dpop_token}")),
            (DPOP_HEADER, plan_req_proof.as_str()),
        ],
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "second_access_token": bearer_raw(&gone_bearer.bearer),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_eq!(
        hdrs.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
        Some("DPoP error=\"invalid_dpop_proof\"")
    );
}
