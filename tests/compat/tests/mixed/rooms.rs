//! Screen PIN and personal data erasure exchange between two neighbouring releases.

use reqwest::header::AUTHORIZATION;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Release, Server, Site};

const SCREEN_PIN: &str = "482917";

/// Set/lock/unlock/remove a screen PIN across `a` <-> `b`, then request erasure on `a` and inspect
/// status + session closure on `b`.
pub(super) async fn exchange_pin_and_erasure(
    site: &Site,
    first: &Release,
    a: &Server,
    b: &Server,
    case: &str,
) {
    let tenant = site.new_tenant(first);
    let (_, member_email) = site.new_member(&tenant, "erasure").await;
    let session = a.sign_in_as(&tenant, &member_email).await;
    let auth = [(AUTHORIZATION.as_str(), session.access.as_str())];

    // Set PIN on `a`, read on `b`, lock on `b`, verify 423 on `a`, unlock on `a`, verify 200 on `b`,
    // then remove on `b` and confirm cleared on `a`.
    let (status, body, _) = a
        .send(
            Method::POST,
            "/v1/auth/screen-pin/set",
            &auth,
            json!({ "pin": SCREEN_PIN }),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: set pin {body}");

    let (status, pin_view, _) = b
        .send(Method::GET, "/v1/auth/screen-pin", &auth, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: get pin {pin_view}");
    assert_eq!(pin_view["is_set"], true, "{case}: pin set on peer");

    let (status, body, _) = b
        .send(Method::POST, "/v1/auth/screen-pin/lock", &auth, Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: lock pin {body}");

    let (status, me_locked, _) = a.send(Method::GET, "/v1/auth/me", &auth, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{case}: /me locked {me_locked}");
    assert_eq!(
        me_locked["person"]["screen_locked"], true,
        "{case}: /me must report screen_locked=true on peer {me_locked}"
    );
    let (status, locked_body, _) = a
        .send(Method::GET, "/v1/auth/screen-pin", &auth, Value::Null)
        .await;
    assert_eq!(
        status,
        StatusCode::LOCKED,
        "{case}: protected route while locked must return 423 on peer {locked_body}"
    );

    let (status, body, _) = a
        .send(
            Method::POST,
            "/v1/auth/screen-pin/unlock",
            &auth,
            json!({ "pin": SCREEN_PIN }),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: unlock pin {body}");

    assert!(
        b.accepts(&session).await,
        "{case}: unlocked session accepted on peer"
    );

    let (status, body, _) = b
        .send(
            Method::POST,
            "/v1/auth/screen-pin/remove",
            &auth,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: remove pin {body}");

    let (status, pin_after, _) = a
        .send(Method::GET, "/v1/auth/screen-pin", &auth, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: get pin after {pin_after}");
    assert_eq!(pin_after["is_set"], false, "{case}: pin removed on peer");

    // Request erasure on `a`, inspect public status on `b`, and confirm immediate session closure
    // across both releases.
    let (status, requested, _) = a
        .send(
            Method::POST,
            "/v1/auth/privacy/erasure",
            &auth,
            json!({ "grace_secs": 3600 }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "{case}: request erasure {requested}"
    );
    let erasure_id = requested["erasure_id"].as_str().unwrap();
    assert_eq!(
        requested["stage"], "can_come_back",
        "{case}: erasure stage {requested}"
    );

    let (status, seen_on_b, _) = b
        .send(
            Method::GET,
            &format!("/v1/auth/privacy/erasure/{erasure_id}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: erasure status on peer {seen_on_b}"
    );
    assert_eq!(seen_on_b["erasure_id"], erasure_id);
    assert_eq!(seen_on_b["stage"], "can_come_back");

    assert!(
        !a.accepts(&session).await && !b.accepts(&session).await,
        "{case}: leaving person's session closed across both releases"
    );

    for action in [
        "auth.screen_pin_set",
        "auth.screen_pin_removed",
        "auth.erasure_requested",
    ] {
        let written: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM auth.audit_log WHERE tenant_id = $1 AND action = $2",
        )
        .bind(Uuid::parse_str(&tenant).unwrap())
        .bind(action)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        assert_eq!(written, 1, "{case}: {action} in the audit log");
    }
}
