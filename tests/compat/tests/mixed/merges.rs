//! Merge and separation exchange between two neighbouring releases.

use reqwest::header::AUTHORIZATION;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Release, Server, Site};

/// Plan on `a`, execute on `b`, list on `a`, plan separation on `b`, execute separation on `a`.
pub(super) async fn exchange_merges(
    site: &Site,
    first: &Release,
    a: &Server,
    b: &Server,
    case: &str,
) {
    let merge_tenant = site.new_tenant(first);
    let (kept_id, kept_email) = site.new_member(&merge_tenant, "kept").await;
    let (gone_id, gone_email) = site.new_member(&merge_tenant, "gone").await;
    let s_kept = a.sign_in_as(&merge_tenant, &kept_email).await;
    let s_gone = b.sign_in_as(&merge_tenant, &gone_email).await;
    let gone_raw = s_gone.access.strip_prefix("Bearer ").unwrap();
    let kept_hdr = [(AUTHORIZATION.as_str(), s_kept.access.as_str())];

    let (status, plan, _) = a
        .send(
            Method::POST,
            "/v1/auth/merges/plan",
            &kept_hdr,
            json!({ "kept": kept_id, "gone": gone_id, "second_access_token": gone_raw }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: merge plan {plan}");
    let (status, merged, _) = b
        .send(
            Method::POST,
            "/v1/auth/merges",
            &kept_hdr,
            json!({
                "kept": kept_id,
                "gone": gone_id,
                "fingerprint": plan["fingerprint"],
                "second_access_token": gone_raw,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: merge {merged}");
    let merge_id = merged["id"].as_str().unwrap();
    assert!(
        !a.accepts(&s_gone).await && !b.accepts(&s_gone).await,
        "{case}: gone closed"
    );
    assert!(
        a.accepts(&s_kept).await && b.accepts(&s_kept).await,
        "{case}: kept alive"
    );

    let (status, listed, _) = a
        .send(Method::GET, "/v1/auth/merges", &kept_hdr, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: list merges {listed}");
    assert_eq!(listed["merges"][0]["id"], merge_id, "{case}: listed merge");

    let (status, sep_plan, _) = b
        .send(
            Method::POST,
            &format!("/v1/auth/merges/{merge_id}/separation/plan"),
            &kept_hdr,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: sep plan {sep_plan}");
    let (status, separated, _) = a
        .send(
            Method::POST,
            &format!("/v1/auth/merges/{merge_id}/separation"),
            &kept_hdr,
            json!({ "fingerprint": sep_plan["fingerprint"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: separate {separated}");
    assert!(
        !a.accepts(&s_kept).await && !b.accepts(&s_kept).await,
        "{case}: kept closed"
    );
    let s_gone_back = b.sign_in_as(&merge_tenant, &gone_email).await;
    assert!(a.accepts(&s_gone_back).await, "{case}: gone works again");

    for action in [
        "auth.member_records_joined",
        "auth.member_records_separated",
    ] {
        let written: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM auth.audit_log WHERE tenant_id = $1 AND action = $2",
        )
        .bind(Uuid::parse_str(&merge_tenant).unwrap())
        .bind(action)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        assert_eq!(written, 1, "{case}: {action} in the audit log");
    }
}
