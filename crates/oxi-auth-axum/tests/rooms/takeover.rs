//! Account takeover defenses: older entrances outrank newer ones, pending codes die on
//! security changes, recovery cleans recent thief additions, and one attacker network cannot
//! starve the owner's email quota.

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{Request, StatusCode};
use chrono::Duration;
use http_body_util::BodyExt;
use oxi_auth_axum::DEVICE_COOKIE;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{AttemptStore, ContactStore, CredentialStore, FactorStore};
use oxi_auth_core::rate_limit::CountKey;
use oxi_auth_core::secret::{SecretString, domain_hash_hex};
use oxi_auth_providers::mail::LetterCourier;
use serde_json::{Value, json};
use tokio::sync::watch;
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, code_in, enrolled_owner, extract_named_cookie_pair, letter_to,
    letters_to, send_get, send_json, sign_in, totp_code,
};

const THIEF: &str = "thief@example.test";
const CONTACTS: &str = "/v1/auth/contacts";

async fn send_from(
    router: &Router,
    peer: SocketAddr,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("request");
    req.extensions_mut().insert(ConnectInfo(peer));
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, parsed)
}

async fn add_and_prove_email(env: &TestEnv, tenant: Uuid, bearer: &str, email: &str) -> Uuid {
    let auth = [(AUTHORIZATION.as_str(), bearer)];
    let (st, _, added) = send_json(
        &env.app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": email }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{added}");
    let id = added["id"].as_str().unwrap();
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &auth,
        json!({ "tenant_id": tenant, "contact_id": id, "purpose": "address_validation" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(env, email).await);
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "address_validation",
            "code": code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    Uuid::parse_str(id).unwrap()
}

fn courier(env: &TestEnv) -> LetterCourier {
    LetterCourier::from_delivery(env.state.letter_delivery())
        .in_time_zone("Asia/Qostanay")
        .unwrap()
}

async fn deliver(courier: &LetterCourier) -> usize {
    let (_running, stop) = watch::channel(false);
    courier.deliver_due(&stop).await.unwrap()
}

/// Attack 1: a thief adds a fresh address and tries to delete the owner's older address at once;
/// removal is deferred for 7 days and the owner can cancel it.
#[tokio::test]
async fn fresh_email_cannot_immediately_remove_older_owner_email() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let owner_contact_id = env.pg.contacts_of(alice.person_id).await.unwrap()[0].id;

    // Owner's email is 10 days old; thief compromises the session today and adds a fresh address.
    env.clock.advance(Duration::days(10));
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let _thief_id = add_and_prove_email(&env, tenant, &session.bearer, THIEF).await;

    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{CONTACTS}/{owner_contact_id}"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "removing an older email when only a fresh one remains must be deferred: {body}"
    );
    assert!(body["leaves_at"].is_string(), "{body}");

    // GET /v1/auth/contacts shows `leaves_at` on the owner's email.
    let (st, _, list) = send_get(&env.app, CONTACTS, &auth).await;
    assert_eq!(st, StatusCode::OK);
    let owner_row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == owner_contact_id.to_string())
        .expect("owner contact stays during grace window");
    assert_eq!(owner_row["leaves_at"], body["leaves_at"]);

    // Owner cancels the scheduled removal.
    let (st, _, cancel_body) = send_json(
        &env.app,
        "POST",
        &format!("{CONTACTS}/{owner_contact_id}/cancel-removal"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{cancel_body}");
    let (st, _, list) = send_get(&env.app, CONTACTS, &auth).await;
    assert_eq!(st, StatusCode::OK);
    let owner_row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == owner_contact_id.to_string())
        .unwrap();
    assert!(owner_row.get("leaves_at").is_none(), "{owner_row}");
}

/// Attack 2: pending recovery codes and tokens must die when the owner changes the password.
#[tokio::test]
async fn password_change_cancels_pending_recovery_code_and_token() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;

    let ask = async || {
        let (st, _, started) = send_json(
            &env.app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({ "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let code = code_in(&letter_to(&env, ALICE).await);
        (started["challenge_id"].as_str().unwrap().to_owned(), code)
    };

    // Thief obtains one verified recovery token and keeps one unverified recovery code.
    let (chal_1, code_1) = ask().await;
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({ "challenge_id": chal_1, "purpose": "account_recovery", "code": code_1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    let recovery_token = verified["recovery_token"].as_str().unwrap().to_owned();
    let (chal_2, code_2) = ask().await;

    // Owner changes their password.
    let new_hash = env.hash("new secure owner passphrase 2026").await;
    env.pg
        .set_password(
            alice.person_id,
            SecretString::new(new_hash),
            false,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();

    // Both the previously issued recovery token and the unverified code must now be dead.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": recovery_token,
            "new_password": "thief takeover passphrase 2026"
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "stale recovery token must not survive a password change: {body}"
    );

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({ "challenge_id": chal_2, "purpose": "account_recovery", "code": code_2 }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "pending recovery code must not survive a password change: {body}"
    );
}

/// Attack 3: removing an address invalidates pending recovery codes issued to it.
#[tokio::test]
async fn removing_address_cancels_pending_recovery_code() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    env.clock.advance(Duration::days(10));
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let thief_id = add_and_prove_email(&env, tenant, &session.bearer, THIEF).await;

    // Thief starts recovery to thief's email before owner kicks them out.
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": THIEF, "purpose": "account_recovery" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, THIEF).await);

    // Owner immediately removes thief's fresh address (owner's 10-day email remains).
    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{CONTACTS}/{thief_id}"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Thief tries to verify the recovery code after their email was removed.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "account_recovery",
            "code": code
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "recovery code to a removed address must not work: {body}"
    );
}

/// Attack 4: a single attacker IP is capped at 5 letters/day per address so the owner on another
/// network still gets their recovery code within the 50/day address budget.
#[tokio::test]
async fn single_network_cannot_exhaust_owners_daily_email_quota() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    let attacker = SocketAddr::from(([198, 51, 100, 10], 40000));
    let owner = SocketAddr::from(([203, 0, 113, 5], 40001));
    let body = json!({ "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery" });

    // Attacker sends 3 (fills 15-min bucket), then 15-min window elapses and attacker sends 2
    // more -> 6th request hits the 5/day per-network cap.
    for i in 0..3 {
        let (st, ans) = send_from(
            &env.app,
            attacker,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "req {i}: {ans}");
    }
    // AttemptStore uses wall-clock TTL; clear ONLY the 15-min bucket while keeping daily buckets.
    let email_hash = domain_hash_hex("oxi-auth.email-hash.v1", ALICE.as_bytes());
    let network = domain_hash_hex(
        "oxi-auth.rl-bucket.v1",
        attacker.ip().to_string().as_bytes(),
    );
    env.state
        .attempts()
        .clear(CountKey::recent(&format!(
            "email_code_network:{email_hash}:{network}"
        )))
        .await
        .unwrap();

    for i in 3..5 {
        let (st, ans) = send_from(
            &env.app,
            attacker,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "req {i}: {ans}");
    }
    let (st, ans) = send_from(
        &env.app,
        attacker,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "attacker IP must be capped at 5 letters/day: {ans}"
    );

    // Owner on another IP still gets their recovery letter.
    let (st, ans) = send_from(
        &env.app,
        owner,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "owner must not be starved: {ans}");
}

/// Even if strangers exhaust the 50/day unknown-device cap across many networks, the owner's
/// recognized device keeps its own 50/day known-device budget.
#[tokio::test]
async fn strangers_exhausting_unknown_daily_quota_do_not_starve_known_device() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    // Sign in once to obtain a recognized device cookie for Alice.
    let (_, headers, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    let device_cookie = extract_named_cookie_pair(&headers, DEVICE_COOKIE);

    let body = json!({ "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery" });
    // 50 requests spread across 17 distinct unknown IPs (<= 3 per IP) fill the 50/day unknown cap.
    for i in 0..50_u8 {
        let ip = SocketAddr::from(([198, 51, 100, 1 + (i / 3)], 41000 + u16::from(i)));
        let (st, ans) = send_from(
            &env.app,
            ip,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "req {i}: {ans}");
    }

    // 51st request from another unknown IP is rejected.
    let stranger_ip = SocketAddr::from(([198, 51, 100, 200], 42000));
    let (st, ans) = send_from(
        &env.app,
        stranger_ip,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "unknown devices must be capped at 50/day: {ans}"
    );

    // Owner's recognized device still gets their recovery letter from the known-device budget.
    let owner_ip = SocketAddr::from(([203, 0, 113, 99], 42001));
    let (st, ans) = send_from(
        &env.app,
        owner_ip,
        "POST",
        "/v1/auth/email-otp/start",
        &[(COOKIE.as_str(), device_cookie.as_str())],
        body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "known device must not be starved by strangers: {ans}"
    );
}

/// Full end-to-end takeover recovery: thief adds fresh email + passkey + schedules owner's email
/// to leave; owner recovers via old email, sees `recent_additions`, resets with
/// `remove_recent: true`, and keeps their older TOTP while wiping the thief's additions.
#[tokio::test]
async fn owner_recovers_cancels_scheduled_removal_and_wipes_thief_additions() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let owner = enrolled_owner(&env, tenant, ALICE, PASSWORD).await;
    let owner_contact_id = env.pg.contacts_of(owner.person_id).await.unwrap()[0].id;

    // 10 days later, owner's email and TOTP are mature. Thief somehow compromises a session
    // without old TOTP (or adds fresh email, makes it primary, adds a fresh passkey, and tries
    // to remove the owner's email).
    env.clock.advance(Duration::days(10));
    let t10 = env.clock.now();
    // Simulate a thief adding a fresh email, fresh passkey, and scheduling removal of owner's email.
    let thief_contact = env
        .pg
        .add_contact(
            owner.person_id,
            &oxi_auth_core::contact::Email::parse(THIEF).unwrap().into(),
            t10,
        )
        .await
        .unwrap();
    env.pg
        .confirm_contact(owner.person_id, thief_contact.id, &Occasion::at(t10))
        .await
        .unwrap();
    env.pg
        .make_primary(owner.person_id, thief_contact.id)
        .await
        .unwrap();
    let thief_key = PasskeyRecord {
        id: Uuid::now_v7(),
        person_id: owner.person_id,
        rp_id: "auth.example.test".to_owned(),
        credential_id: "thief-cred".to_owned(),
        credential_json: json!({ "id": "thief-cred" }),
        sign_count: 0,
        backup_eligible: true,
        backup_state: true,
        label: "Thief key".to_owned(),
        created_at: t10,
        last_used_at: None,
        revoked_at: None,
    };
    let thief_key_id = thief_key.id;
    env.pg
        .add_passkey(thief_key, &Occasion::at(t10))
        .await
        .unwrap();
    let outcome = env
        .pg
        .remove_contact(
            owner.person_id,
            owner_contact_id,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(t10),
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        oxi_auth_core::recovery::RemovalOutcome::Scheduled { .. }
    ));

    // Owner starts recovery to their older email and verifies the code.
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, ALICE).await);
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "account_recovery",
            "code": code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    let additions = verified["recent_additions"].as_array().unwrap();
    assert_eq!(
        additions.len(),
        2,
        "thief email + thief passkey: {verified}"
    );
    assert!(additions.iter().any(|a| a["kind"] == "contact"));
    assert!(additions.iter().any(|a| a["kind"] == "passkey"));
    assert!(
        !additions.iter().any(|a| a["kind"] == "totp"),
        "old TOTP must never be offered for removal"
    );

    // Owner sets new password with `remove_recent: true`.
    let new_pw = "recovered secure owner passphrase 2026";
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": verified["recovery_token"],
            "new_password": new_pw,
            "remove_recent": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Thief's email and passkey are gone; owner's email is primary with leaves_at cleared.
    let contacts = env.pg.contacts_of(owner.person_id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].id, owner_contact_id);
    assert!(contacts[0].is_primary);
    assert_eq!(contacts[0].leaves_at, None);
    let active_keys = env.pg.list_passkeys(owner.person_id).await.unwrap();
    assert!(!active_keys.iter().any(|k| k.id == thief_key_id));

    // Owner's old TOTP is still required and works for login.
    let (st, _, login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": new_pw }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{login}");
    env.clock.advance(Duration::seconds(30));
    let (st, _, done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": login["mfa_challenge_id"],
            "code": totp_code(&env, &owner.secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
}

/// LetterCourier delivers the 7-day warning letter with the leave date and finalizes the removal
/// once the 7-day grace period has passed.
#[tokio::test]
async fn courier_finishes_scheduled_removal_after_seven_days() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let owner_contact_id = env.pg.contacts_of(alice.person_id).await.unwrap()[0].id;

    env.clock.advance(Duration::days(10));
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let thief_id = add_and_prove_email(&env, tenant, &session.bearer, THIEF).await;

    // Drain address_added letter first.
    let c = courier(&env);
    deliver(&c).await;
    let before = letters_to(&env, ALICE).await.len();

    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{CONTACTS}/{owner_contact_id}"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");

    // Deliver the `address_leaving` warning letters.
    assert_eq!(deliver(&c).await, 2);
    let hers = letters_to(&env, ALICE).await;
    assert_eq!(hers.len(), before + 1);
    let warning_text = hers.last().unwrap()["text"].as_str().unwrap();
    assert!(
        warning_text.contains("(UTC+5)"),
        "warning letter must carry the formatted leave time: {warning_text}"
    );

    // Advance 7 days and run the courier again -> removal finishes and `address_removed` goes out.
    env.clock.advance(Duration::days(7));
    assert_eq!(deliver(&c).await, 2);
    let contacts = env.pg.contacts_of(alice.person_id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].id, thief_id);
    assert!(contacts[0].is_primary);
    let hers_after = letters_to(&env, ALICE).await;
    assert_eq!(hers_after.len(), before + 2);
}

/// having a second old entrance (e.g. a 30-day-old
/// phone next to a 30-day-old primary email, without mature 2FA) must NEVER let a fresh session
/// immediately delete the primary email and bypass the 7-day grace window.
#[tokio::test]
async fn two_old_entrances_without_mature_2fa_cannot_bypass_seven_day_grace_period() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let email_a = env.pg.contacts_of(alice.person_id).await.unwrap()[0].id;

    // Day 0: Alice also proves a phone number B (so on day 30 both email A and phone B are old).
    let t0 = env.clock.now();
    let phone_b = oxi_auth_core::contact::Phone::parse("+12025550100", "KZ".parse().unwrap())
        .unwrap()
        .into();
    let phone_contact = env
        .pg
        .add_contact(alice.person_id, &phone_b, t0)
        .await
        .unwrap();
    env.pg
        .confirm_contact(alice.person_id, phone_contact.id, &Occasion::at(t0))
        .await
        .unwrap();

    // Day 30: attacker compromises a session without TOTP/passkey, adds fresh email C, and tries
    // to delete primary email A.
    env.clock.advance(Duration::days(30));
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let _email_c = add_and_prove_email(&env, tenant, &session.bearer, THIEF).await;

    // Drain prior letters so we observe only the warning triggered by DELETE A.
    let c = courier(&env);
    deliver(&c).await;
    let before = letters_to(&env, ALICE).await.len();

    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{CONTACTS}/{email_a}"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "deleting a 30-day-old email without mature 2FA must schedule 7-day grace even with another 30-day-old phone: {body}"
    );
    let leaves_at = body["leaves_at"].as_str().unwrap().to_owned();

    // Warning letter MUST go to Alice's email A immediately.
    assert_eq!(deliver(&c).await, 2);
    let hers = letters_to(&env, ALICE).await;
    assert_eq!(
        hers.len(),
        before + 1,
        "owner must receive address_leaving warning on email A"
    );

    // Repeating DELETE A later keeps the exact same promised `leaves_at` deadline.
    env.clock.advance(Duration::hours(2));
    let fresh_session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let fresh_auth = [(AUTHORIZATION.as_str(), fresh_session.bearer.as_str())];
    let (st, _, body_again) = send_json(
        &env.app,
        "DELETE",
        &format!("{CONTACTS}/{email_a}"),
        &fresh_auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body_again}");
    assert_eq!(body_again["leaves_at"], json!(leaves_at));
}
