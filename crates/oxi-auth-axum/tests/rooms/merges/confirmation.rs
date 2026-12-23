//! Confirmation code and policy tests for the merges HTTP room.

use axum::http::StatusCode;
use chrono::Duration;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::merge::{ConfirmFrom, MergeCase, MergePolicy, MergePolicyError, MergeRuling};
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{AuditStore, MembershipStore};
use serde_json::json;

use super::{CONFIRMATION, MERGES, PLAN, post};
use crate::support::{PASSWORD, TestEnv, code_in, letter_to, send_json, sign_in};

struct FixedPolicy(Result<MergeRuling, String>);

impl MergePolicy for FixedPolicy {
    async fn judge(&self, _: &MergeCase) -> Result<MergeRuling, MergePolicyError> {
        self.0.clone().map_err(MergePolicyError)
    }
}

#[tokio::test]
async fn confirmation_code_is_bound_to_plan_and_never_accepted_by_email_otp() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-confirm").await;
    let _owner = env
        .member(
            org,
            "owner-c@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let kept = env
        .member(org, "kept-c@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-c@example.test", Some(PASSWORD), None, false)
        .await;
    let app = env.app_with(|b| {
        b.merge_policy(FixedPolicy(Ok(MergeRuling::NeedsConfirmation(
            ConfirmFrom::Gone,
        ))))
    });
    let s_owner = sign_in(&app, org, "owner-c@example.test", PASSWORD).await;

    let (st, plan) = post(
        &app,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["confirmation_needed"], "gone");
    let fp = plan["fingerprint"].as_str().unwrap().to_owned();

    // Executing without the confirmation code is refused with `403 confirmation_needed`.
    let (st, body) = post(
        &app,
        MERGES,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id, "fingerprint": fp }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "confirmation_needed");

    // Asking confirmation for the wrong record or an outdated fingerprint fails cleanly.
    let (st, _) = post(
        &app,
        CONFIRMATION,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": kept.person_id,
            "fingerprint": fp,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, body) = post(
        &app,
        CONFIRMATION,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": gone.person_id,
            "fingerprint": "stale-fingerprint",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "plan_outdated");

    // Request confirmation for `gone`: letter goes to `gone-c@example.test`.
    let (st, conf) = post(
        &app,
        CONFIRMATION,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": gone.person_id,
            "fingerprint": fp,
            "language": "en",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{conf}");
    let challenge_id = conf["challenge_id"].as_str().unwrap().to_owned();
    let letter = letter_to(&env, "gone-c@example.test").await;
    assert_eq!(letter["subject"], "Operator: confirm account merge");
    let code = code_in(&letter);

    // `/v1/auth/email-otp/*` NEVER accepts `merge_confirmation` or a merge confirmation challenge.
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": org,
            "email": "gone-c@example.test",
            "purpose": "merge_confirmation",
        }),
    )
    .await;
    assert!(st.is_client_error(), "email-otp/start must reject: {st}");

    for purpose in [
        "merge_confirmation",
        "sign_in",
        "second_step",
        "low_assurance_login",
        "address_validation",
        "account_recovery",
        "device_confirmation",
    ] {
        let (st, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            &[],
            json!({
                "challenge_id": challenge_id,
                "purpose": purpose,
                "code": code,
            }),
        )
        .await;
        assert!(
            st.is_client_error(),
            "email-otp/verify({purpose}) must reject merge code: {st}"
        );
    }

    // Wrong code is rejected (`401 invalid_email_otp`).
    let (st, body) = post(
        &app,
        MERGES,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_id, "code": "00000000" }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_email_otp");

    // Right code with matching fingerprint executes the merge.
    let (st, merged) = post(
        &app,
        MERGES,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_id, "code": code }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");
}

#[tokio::test]
async fn policy_refusal_failure_outdated_plan_and_expired_undo() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-policy").await;
    let _owner = env
        .member(
            org,
            "owner-p@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let kept = env
        .member(org, "kept-p@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-p@example.test", Some(PASSWORD), None, false)
        .await;
    let s_owner = sign_in(&env.app, org, "owner-p@example.test", PASSWORD).await;

    // Policy refusal -> `403 refused_by_rule`.
    let refusing = env.app_with(|b| {
        b.merge_policy(FixedPolicy(Ok(MergeRuling::Refused {
            rule: "active_loan".to_owned(),
            reason: "close active loans first".to_owned(),
        })))
    });
    let (st, body) = post(
        &refusing,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "refused_by_rule");

    // Policy error -> `503 merge_rule_failed`.
    let failing =
        env.app_with(|b| b.merge_policy(FixedPolicy(Err("policy service down".to_owned()))));
    let (st, body) = post(
        &failing,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "merge_rule_failed");

    // Outdated fingerprint -> `409 plan_outdated`; expired undo window -> `409 undo_expired`.
    let short_undo = env.app_with(|b| b.merge_undo_for(Duration::zero()));
    let (st, plan) = post(
        &short_undo,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    let (st, body) = post(
        &short_undo,
        MERGES,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": "wrong-fingerprint",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "plan_outdated");

    let (st, merged) = post(
        &short_undo,
        MERGES,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": plan["fingerprint"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");
    let merge_id = merged["id"].as_str().unwrap();

    // `undo_until == merged_at`, so PostgreSQL's clock is already at or past the undo deadline.
    let (st, body) = post(
        &short_undo,
        &format!("/v1/auth/merges/{merge_id}/separation/plan"),
        &s_owner.bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "undo_expired");
}

#[tokio::test]
async fn policy_refusal_does_not_burn_confirmation_code_and_foreign_tenant_code_is_rejected() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (
        env.tenant("org-burn-a").await,
        env.tenant("org-burn-b").await,
    );
    let owner = env
        .member(
            org_a,
            "owner-burn@example.test",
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
    let kept = env
        .member(org_a, "kept-burn@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org_a, "gone-burn@example.test", Some(PASSWORD), None, false)
        .await;
    for person in [kept.person_id, gone.person_id] {
        env.pg
            .add_member(
                person,
                NewMembership {
                    tenant_id: org_b,
                    requires_second_factor: false,
                    role: None,
                },
                env.clock.now(),
            )
            .await
            .unwrap();
    }

    let confirm_app = env.app_with(|b| {
        b.merge_policy(FixedPolicy(Ok(MergeRuling::NeedsConfirmation(
            ConfirmFrom::Gone,
        ))))
    });
    let refusing_app = env.app_with(|b| {
        b.merge_policy(FixedPolicy(Ok(MergeRuling::Refused {
            rule: "active_loan".to_owned(),
            reason: "close active loans first".to_owned(),
        })))
    });
    let failing_app =
        env.app_with(|b| b.merge_policy(FixedPolicy(Err("policy service down".to_owned()))));

    let s_owner_a = sign_in(&confirm_app, org_a, "owner-burn@example.test", PASSWORD).await;
    let s_owner_b = sign_in(&confirm_app, org_b, "owner-burn@example.test", PASSWORD).await;

    let (st, plan) = post(
        &confirm_app,
        PLAN,
        &s_owner_a.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    let fp = plan["fingerprint"].as_str().unwrap().to_owned();

    // Request a confirmation code in `org_a`.
    let (st, conf_a) = post(
        &confirm_app,
        CONFIRMATION,
        &s_owner_a.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": gone.person_id,
            "fingerprint": fp,
            "language": "en",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{conf_a}");
    let challenge_a = conf_a["challenge_id"].as_str().unwrap().to_owned();
    let code_a = code_in(&letter_to(&env, "gone-burn@example.test").await);

    // Policy refusal and policy failure MUST NOT consume `challenge_a`.
    let (st, body) = post(
        &refusing_app,
        MERGES,
        &s_owner_a.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_a, "code": code_a }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "refused_by_rule");

    let (st, body) = post(
        &failing_app,
        MERGES,
        &s_owner_a.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_a, "code": code_a }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "merge_rule_failed");

    // Request a second confirmation code from `org_b` for the exact same fingerprint, then try to
    // redeem `org_b`'s code from `org_a`'s session -> MUST be rejected with `401 invalid_email_otp`.
    let (st, conf_b) = post(
        &confirm_app,
        CONFIRMATION,
        &s_owner_b.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": gone.person_id,
            "fingerprint": fp,
            "language": "en",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{conf_b}");
    let challenge_b = conf_b["challenge_id"].as_str().unwrap().to_owned();
    let code_b = code_in(&letter_to(&env, "gone-burn@example.test").await);

    let (st, body) = post(
        &confirm_app,
        MERGES,
        &s_owner_a.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_b, "code": code_b }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_email_otp");

    // Original `org_a` code is still unburned and completes the merge cleanly.
    let (st, merged) = post(
        &confirm_app,
        MERGES,
        &s_owner_a.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_a, "code": code_a }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{merged}");
}

#[tokio::test]
async fn confirmation_code_issuance_and_failure_are_audited() {
    let env = TestEnv::start().await;
    let org = env.tenant("org-code-audit").await;
    let owner = env
        .member(
            org,
            "owner-ca@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let kept = env
        .member(org, "kept-ca@example.test", Some(PASSWORD), None, false)
        .await;
    let gone = env
        .member(org, "gone-ca@example.test", Some(PASSWORD), None, false)
        .await;
    let app = env.app_with(|b| {
        b.merge_policy(FixedPolicy(Ok(MergeRuling::NeedsConfirmation(
            ConfirmFrom::Gone,
        ))))
    });
    let s_owner = sign_in(&app, org, "owner-ca@example.test", PASSWORD).await;

    let (st, plan) = post(
        &app,
        PLAN,
        &s_owner.bearer,
        json!({ "kept": kept.person_id, "gone": gone.person_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    let fp = plan["fingerprint"].as_str().unwrap().to_owned();

    let (st, conf) = post(
        &app,
        CONFIRMATION,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "record": gone.person_id,
            "fingerprint": fp,
            "language": "en",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{conf}");
    let challenge_id = conf["challenge_id"].as_str().unwrap().to_owned();

    let (st, body) = post(
        &app,
        MERGES,
        &s_owner.bearer,
        json!({
            "kept": kept.person_id,
            "gone": gone.person_id,
            "fingerprint": fp,
            "confirmations": [{ "challenge_id": challenge_id, "code": "00000000" }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_email_otp");

    env.pg.settle_refusals().await;
    let entries = env
        .pg
        .read_audit(
            org,
            AuditQuery {
                about: AuditAbout::DoneBy(owner.person_id),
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

    assert!(
        entries.iter().any(|entry| {
            entry.action == "auth.email_otp_issued"
                && entry.result == "done"
                && entry.details["purpose"] == "merge_confirmation"
        }),
        "expected merge confirmation code issuance audit entry: {entries:?}"
    );
    assert!(
        entries.iter().any(|entry| {
            entry.action == "auth.member_records_joined"
                && entry.result == "refused"
                && entry.reason.as_deref() == Some("invalid_email_otp")
        }),
        "expected failed merge confirmation code audit entry: {entries:?}"
    );
}
