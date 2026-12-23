//! Multi-schema isolation, independent sites/cookies/BFF proofs, and shared host transaction
//! rollback & pool cleanliness on real PostgreSQL 19.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{COOKIE, HOST, SET_COOKIE};
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use oxi_auth_axum::{AuthRouterState, AuthSetup, BFF_PROOF_HEADER, Site, Sites, build_auth_routes};
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::Email;
use oxi_auth_core::invitation::{NewInvitation, new_invitation_token};
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    Actor, AsyncPasswordHasher, ByServer, DynBreachChecker, InvitationStore, NewAssignment,
    PeopleStore, PlaceSpec, PlaceStore, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::session::{BffSigningKey, sign_bff_sender_proof};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::store::{create_member, put_places, redeem_address_proof, require};
use oxi_auth_pg::{DEFAULT_LOCK_WAIT, PgAuthStore};
use oxi_auth_providers::{BreachedPasswordFile, KeyFile, PasskeyConfig, StandardProviders};
use pedal::auth::{RIDERS, STAFF};
use pedal::branches::open_branch;
use pedal::database::{self, APP_LOGIN, Database, STAFF_IDENTITY_LOGIN};
use pedal::error::RentalError;
use pedal::permissions::{self, BIKES_HAND_OUT, BIKES_VIEW};
use pedal::staff::first_owner;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{BREACH_FILE, Letters, OWNER, PASSWORD, Rental};

const STAFF_PASSWORD: &str = "silver compass under granite";
const LEGACY_SENDER_HEADER: &str = "x-oxi-sender-proof";

fn pg_code<T>(result: Result<T, sqlx::Error>) -> String {
    result
        .err()
        .and_then(|err| err.into_database_error())
        .and_then(|err| err.code().map(std::borrow::Cow::into_owned))
        .unwrap_or_default()
}

/// Build an independent `AuthRouterState` for custom multi-site / BFF isolation scenarios.
async fn build_custom_router(
    seed: u8,
    public_base_url: &str,
    sites: Sites,
    session_cookie: &str,
    store: &PgAuthStore,
    bff_keys: Vec<BffSigningKey>,
) -> Arc<AuthRouterState> {
    let secret = |part: u8| format!("{seed:02x}{part:02x}").repeat(16);
    let keys_json = json!({
        "access_jwt": { "active_kid": "access-1", "active_seed_hex": secret(1) },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": secret(2) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": secret(3) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": secret(4) },
    });
    let key_file = std::env::temp_dir().join(format!("pedal-custom-keys-{}.json", Uuid::now_v7()));
    std::fs::write(&key_file, keys_json.to_string()).unwrap();
    let keys = KeyFile::open(&key_file).unwrap();
    let passkeys = PasskeyConfig::new("pedal.example", "https://pedal.example", "Pedal").unwrap();
    let breached = BreachedPasswordFile::open(Path::new(BREACH_FILE)).unwrap();
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(breached)),
        WeakPasswordList::builtin(),
    );
    let auth = AuthRouterState::builder(AuthSetup {
        store: store.clone(),
        providers: StandardProviders::new(&passkeys).unwrap(),
        keys: keys.rings(),
        pseudonym_salt: SecretString::new(format!("custom multi-site salt for seed {seed}")),
        password_gate: gate,
        public_base_url: public_base_url.to_owned(),
        sites,
        title: format!("Pedal {seed}"),
        session_cookie: session_cookie.to_owned(),
        phone_country: "KZ".parse().unwrap(),
    })
    .bff_signing_keys(bff_keys)
    .mail_sender(Letters::default())
    .issuer("https://pedal.example/auth/riders")
    .audience("https://pedal.example/auth/riders")
    .deployment_realm("pedal-isolation-test")
    .build()
    .unwrap();
    keys.follow(
        store.clone(),
        auth.deployment_realm(),
        AuthRouterState::system_clock(),
    )
    .await
    .unwrap();
    std::fs::remove_file(&key_file).unwrap();
    auth
}

async fn send_router(
    app: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or_default(),
    )
}

#[tokio::test]
async fn two_schemas_migrate_in_parallel_and_isolate_db_roles() {
    // Declare the database guard first so it drops after all connection pools close.
    let (name, port, _database) = Rental::empty_database().await;
    let owner: PgConnectOptions = Rental::dsn(port, OWNER, &name).parse().unwrap();
    let (rider_schema, rider_rule) = database::riders().unwrap();
    let (staff_schema, staff_rule) = database::staff().unwrap();
    let rider_catalog = permissions::riders().unwrap();
    let staff_catalog = permissions::staff().unwrap();

    let (rider_report, staff_report) = tokio::try_join!(
        oxi_auth_pg::migrate(
            &owner,
            &rider_schema,
            &rider_rule,
            &rider_catalog,
            DEFAULT_LOCK_WAIT,
        ),
        oxi_auth_pg::migrate(
            &owner,
            &staff_schema,
            &staff_rule,
            &staff_catalog,
            DEFAULT_LOCK_WAIT,
        ),
    )
    .unwrap();
    assert!(!rider_report.applied.is_empty());
    assert_eq!(rider_report.applied, staff_report.applied);

    // Connect runs verify_roles, verify_login, inspect_access, inspect_functions, inspect_catalog.
    let app_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&Rental::dsn(port, APP_LOGIN, &name))
        .await
        .unwrap();
    let staff_identity: PgConnectOptions = Rental::dsn(port, STAFF_IDENTITY_LOGIN, &name)
        .parse()
        .unwrap();
    let db = Database::connect(app_pool, &staff_identity).await.unwrap();
    db.riders.verify_readiness().await.unwrap();
    db.staff.verify_readiness().await.unwrap();

    // Verify auth_rider_tenant and auth_staff_tenant cannot touch each other's schemas or their
    // own schema's identity-only tables, hidden columns, or identity-only functions.
    let check_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&Rental::dsn(port, APP_LOGIN, &name))
        .await
        .unwrap();
    for (role, own, foreign) in [
        ("auth_rider_tenant", "auth_rider", "auth_staff"),
        ("auth_staff_tenant", "auth_staff", "auth_rider"),
    ] {
        let forbidden_queries = [
            format!("SELECT 1 FROM {foreign}.place LIMIT 1"),
            format!("SELECT 1 FROM {foreign}.person LIMIT 1"),
            format!("SELECT 1 FROM {foreign}.session LIMIT 1"),
            format!("SELECT 1 FROM {foreign}.audit_log LIMIT 1"),
            format!("SELECT person_id FROM {foreign}.hold_people(ARRAY[]::uuid[])"),
            format!("SELECT created FROM {foreign}.audit_rotate()"),
            format!("SELECT 1 FROM {own}.password_credential LIMIT 1"),
            format!("SELECT 1 FROM {own}.contact LIMIT 1"),
            format!("SELECT 1 FROM {own}.signing_keys LIMIT 1"),
            format!("SELECT 1 FROM {own}.one_time_values LIMIT 1"),
            format!("SELECT 1 FROM {own}.one_time_codes LIMIT 1"),
            format!("SELECT 1 FROM {own}.security_letter LIMIT 1"),
            format!("SELECT 1 FROM {own}.attempt_counts LIMIT 1"),
            format!("SELECT 1 FROM {own}.totp_active LIMIT 1"),
            format!("SELECT 1 FROM {own}.passkey LIMIT 1"),
            format!("SELECT created FROM {own}.audit_rotate()"),
            format!("SELECT merged_into FROM {own}.person LIMIT 1"),
            format!("SELECT token_hash FROM {own}.invitation LIMIT 1"),
            format!("SELECT refresh_salt FROM {own}.session LIMIT 1"),
            format!("SELECT digest FROM {own}.access_key LIMIT 1"),
        ];
        for sql in forbidden_queries {
            let mut tx = check_pool.begin().await.unwrap();
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
                .execute(&mut *tx)
                .await
                .unwrap();
            let err_code = pg_code(
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                    .execute(&mut *tx)
                    .await,
            );
            assert_eq!(err_code, "42501", "{role} must be denied: {sql}");
            tx.rollback().await.unwrap();
        }
    }

    check_pool.close().await;
    db.riders.db().close().await;
    db.staff.db().close().await;
    db.rental.close().await;
}

#[tokio::test]
async fn cross_schema_tokens_cookies_invitations_sessions_and_audit_never_cross() {
    let rental = Rental::open().await;
    let company = rental.company;

    // 1. Create a rider and a staff member (plus an owner and branch/role for invitations).
    let (status, rider_body) = rental.sign_up("aizhan@example.org", 168).await;
    assert_eq!(status, StatusCode::CREATED, "{rider_body}");
    let rider_id: Uuid = rider_body["person_id"].as_str().unwrap().parse().unwrap();

    let branch = open_branch(&rental.db, company, "Riverside").await.unwrap();
    let owner = first_owner(
        &rental.db,
        company,
        rental.staff_auth.password_gate(),
        "saule@example.org",
        "Saule",
        &SecretString::new("nine quiet harbours in winter"),
    )
    .await
    .unwrap();
    let owner_actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let mechanic_role = rental
        .db
        .staff
        .create_role(
            company,
            owner_actor,
            "Branch Mechanic".to_owned(),
            vec![BIKES_VIEW.to_owned(), BIKES_HAND_OUT.to_owned()],
        )
        .await
        .unwrap();

    let staff_admitted = rental
        .staff_auth
        .password_gate()
        .admit(
            &SecretString::new(STAFF_PASSWORD),
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: Vec::new(),
            },
        )
        .await
        .unwrap();
    let staff_hash = rental
        .staff_auth
        .password_hasher()
        .hash_new_password(staff_admitted)
        .await
        .unwrap();
    let now = Utc::now();
    let staff_member = rental
        .db
        .staff
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("timur@example.org").unwrap().into(),
                    now,
                )],
                password_hash: Some(SecretString::new(staff_hash)),
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: company,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    rental
        .db
        .staff
        .assign_role(
            company,
            owner_actor,
            NewAssignment {
                holder: RoleHolder::Member(staff_member.membership_id),
                role_id: mechanic_role,
                place_id: branch,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    // 2. Browser login in BOTH schemas produces independent access tokens and independent
    //    `__Host-` refresh cookies.
    let login_req = |path: &str, email: &str, pw: &str| {
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "tenant_id": company,
                    "identifier": email,
                    "password": pw,
                    "client": "browser",
                })
                .to_string(),
            ))
            .unwrap()
    };
    let (st, rider_hdrs, rider_login) = rental
        .send_full(login_req(
            "/auth/riders/v1/auth/login",
            "aizhan@example.org",
            PASSWORD,
        ))
        .await;
    assert_eq!(st, StatusCode::OK, "{rider_login}");
    let rider_access = rider_login["access_token"].as_str().unwrap().to_owned();
    let rider_cookie = Rental::cookie_value(&rider_hdrs, RIDERS.cookie).unwrap();
    assert!(Rental::cookie_value(&rider_hdrs, STAFF.cookie).is_none());

    let (st, staff_hdrs, staff_login) = rental
        .send_full(login_req(
            "/auth/staff/v1/auth/login",
            "timur@example.org",
            STAFF_PASSWORD,
        ))
        .await;
    assert_eq!(st, StatusCode::OK, "{staff_login}");
    let staff_access = staff_login["access_token"].as_str().unwrap().to_owned();
    let staff_cookie = Rental::cookie_value(&staff_hdrs, STAFF.cookie).unwrap();
    assert!(Rental::cookie_value(&staff_hdrs, RIDERS.cookie).is_none());

    // 3. Cross-schema access token refusal on both module routes and project routes.
    assert_eq!(
        rental.get("/auth/staff/v1/auth/me", &rider_access).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental
            .get(&format!("/branches/{branch}/bikes"), &rider_access)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental.get("/auth/riders/v1/auth/me", &staff_access).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental.get("/riders/me", &staff_access).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental.get("/riders/me", &rider_access).await.0,
        StatusCode::OK
    );
    assert_eq!(
        rental
            .get(&format!("/branches/{branch}/bikes"), &staff_access)
            .await
            .0,
        StatusCode::OK
    );

    // 4. Cross-schema refresh cookie refusal: wrong cookie name AND copied value under target
    //    cookie name are both rejected with 401.
    let refresh_req = |path: &str, cookie_header: String| {
        Request::post(path)
            .header("content-type", "application/json")
            .header(COOKIE, cookie_header)
            .body(Body::from("{}"))
            .unwrap()
    };
    assert_eq!(
        rental
            .send(refresh_req(
                "/auth/staff/v1/auth/refresh",
                format!("{}={rider_cookie}", RIDERS.cookie),
            ))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental
            .send(refresh_req(
                "/auth/staff/v1/auth/refresh",
                format!("{}={rider_cookie}", STAFF.cookie),
            ))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental
            .send(refresh_req(
                "/auth/riders/v1/auth/refresh",
                format!("{}={staff_cookie}", RIDERS.cookie),
            ))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // 5. Same browser carrying BOTH cookies refreshes each schema independently, and logging out
    //    of riders clears only `__Host-pedal_rider` while keeping staff live.
    let both_cookies = format!(
        "{}={rider_cookie}; {}={staff_cookie}",
        RIDERS.cookie, STAFF.cookie
    );
    let (st, hdrs, refreshed_rider) = rental
        .send_full(refresh_req(
            "/auth/riders/v1/auth/refresh",
            both_cookies.clone(),
        ))
        .await;
    assert_eq!(st, StatusCode::OK, "{refreshed_rider}");
    let rider_cookie_2 = Rental::cookie_value(&hdrs, RIDERS.cookie).unwrap();
    assert!(Rental::cookie_value(&hdrs, STAFF.cookie).is_none());
    let rider_access_2 = refreshed_rider["access_token"].as_str().unwrap().to_owned();

    let (st, hdrs, refreshed_staff) = rental
        .send_full(refresh_req("/auth/staff/v1/auth/refresh", both_cookies))
        .await;
    assert_eq!(st, StatusCode::OK, "{refreshed_staff}");
    let staff_cookie_2 = Rental::cookie_value(&hdrs, STAFF.cookie).unwrap();
    assert!(Rental::cookie_value(&hdrs, RIDERS.cookie).is_none());

    let logout_rider = Request::post("/auth/riders/v1/auth/logout")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {rider_access_2}"))
        .header(
            COOKIE,
            format!(
                "{}={rider_cookie_2}; {}={staff_cookie_2}",
                RIDERS.cookie, STAFF.cookie
            ),
        )
        .body(Body::from("{}"))
        .unwrap();
    let (st, logout_hdrs, _) = rental.send_full(logout_rider).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        Rental::cookie_value(&logout_hdrs, RIDERS.cookie).as_deref(),
        Some("")
    );
    assert!(Rental::cookie_value(&logout_hdrs, STAFF.cookie).is_none());
    assert!(
        logout_hdrs
            .get_all(SET_COOKIE)
            .iter()
            .any(|v| v.to_str().unwrap_or_default().contains("Max-Age=0"))
    );

    // Rider cookie is revoked, while the staff cookie still refreshes cleanly.
    assert_eq!(
        rental
            .send(refresh_req(
                "/auth/riders/v1/auth/refresh",
                format!("{}={rider_cookie_2}", RIDERS.cookie),
            ))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rental
            .send(refresh_req(
                "/auth/staff/v1/auth/refresh",
                format!("{}={staff_cookie_2}", STAFF.cookie),
            ))
            .await
            .0,
        StatusCode::OK
    );

    // 6. Invitations & email OTP proofs from one schema are refused in the other.
    let (_raw_inv_token, inv_hash) = new_invitation_token();
    let inv_id = Uuid::now_v7();
    rental
        .db
        .staff
        .invite(
            ByServer,
            NewInvitation {
                id: inv_id,
                tenant_id: company,
                place_id: branch,
                email: Email::parse("newstaff@example.org").unwrap(),
                locale: Some("en".to_owned()),
                role_id: mechanic_role,
                requires_second_factor: false,
                token_hash: inv_hash.clone(),
                invited_by: owner.membership_id,
                expires_at: now + Duration::hours(24),
            },
            now,
        )
        .await
        .unwrap();
    let cross_accept = rental
        .db
        .riders
        .accept_invitation(company, &inv_hash, rider_id, now)
        .await
        .unwrap_err();
    assert!(
        matches!(cross_accept, AuthError::AccessDenied(_)),
        "staff invitation must not be accepted in rider schema: {cross_accept:?}"
    );
    // Staff invitation remains untouched and open in auth_staff.
    assert_eq!(
        rental
            .db
            .staff
            .open_invitations(company, now)
            .await
            .unwrap()
            .len(),
        1
    );

    // Email OTP challenge and address proof issued by auth_rider cannot be redeemed in auth_staff.
    let rider_proof = rental.prove("other.rider@example.org").await;
    let mut tx = rental.db.rental.begin().await.unwrap();
    let cross_proof_err = rental
        .db
        .staff
        .db()
        .in_tenant(&mut tx, company, async |_| Ok(()))
        .await;
    assert!(cross_proof_err.is_ok());
    tx.rollback().await.unwrap();
    let mut staff_id_tx = rental.db.staff.db().identity_write().await.unwrap();
    let cross_redeem = redeem_address_proof(&mut staff_id_tx, company, &rider_proof, Utc::now())
        .await
        .unwrap_err();
    assert!(
        matches!(cross_redeem, AuthError::AddressNotProved),
        "rider address_proof must be rejected in staff schema: {cross_redeem:?}"
    );
    staff_id_tx.rollback().await.unwrap();

    // 7. Sessions and audit_log are strictly partitioned by schema.
    let rider_sessions_for_staff: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_rider.session WHERE person_id = $1")
            .bind(staff_member.person_id)
            .fetch_one(&rental.superuser)
            .await
            .unwrap();
    let staff_sessions_for_rider: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_staff.session WHERE person_id = $1")
            .bind(rider_id)
            .fetch_one(&rental.superuser)
            .await
            .unwrap();
    assert_eq!(rider_sessions_for_staff, 0);
    assert_eq!(staff_sessions_for_rider, 0);

    let rider_audit_total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_rider.audit_log")
        .fetch_one(&rental.superuser)
        .await
        .unwrap();
    let staff_audit_total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_staff.audit_log")
        .fetch_one(&rental.superuser)
        .await
        .unwrap();
    assert!(rider_audit_total > 0);
    assert!(staff_audit_total > 0);
    let rider_audit_with_staff: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_rider.audit_log WHERE actor_id = $1 OR target_id = $1",
    )
    .bind(staff_member.person_id)
    .fetch_one(&rental.superuser)
    .await
    .unwrap();
    let staff_audit_with_rider: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_staff.audit_log WHERE actor_id = $1 OR target_id = $1",
    )
    .bind(rider_id)
    .fetch_one(&rental.superuser)
    .await
    .unwrap();
    assert_eq!(rider_audit_with_staff, 0);
    assert_eq!(staff_audit_with_rider, 0);

    // 8. Symmetric BFF sender-binding with independent BFF keys and public_base_url `htu`
    //    across two mounted routers.
    let rider_bff_key = BffSigningKey {
        bff_id: "pedal-rider-bff".to_owned(),
        secret: SecretString::new("rider-bff-signing-secret-material-32bytes"),
    };
    let staff_bff_key = BffSigningKey {
        bff_id: "pedal-staff-bff".to_owned(),
        secret: SecretString::new("staff-bff-signing-secret-material-32bytes"),
    };
    let bff_rider_auth = build_custom_router(
        1,
        "https://pedal.example/auth/riders",
        Sites::single("https://pedal.example").unwrap(),
        RIDERS.cookie,
        &rental.db.riders,
        vec![rider_bff_key.clone()],
    )
    .await;
    let bff_staff_auth = build_custom_router(
        2,
        "https://pedal.example/auth/staff",
        Sites::single("https://pedal.example").unwrap(),
        STAFF.cookie,
        &rental.db.staff,
        vec![staff_bff_key],
    )
    .await;
    let bff_app = axum::Router::new()
        .nest(RIDERS.path, build_auth_routes(bff_rider_auth))
        .nest(STAFF.path, build_auth_routes(bff_staff_auth));

    let proof_login = sign_bff_sender_proof(
        &rider_bff_key,
        "POST",
        "https://pedal.example/auth/riders/v1/auth/login",
        "nonce-login-1",
        Utc::now(),
    )
    .unwrap();
    let (st, bff_hdrs, bff_body) = send_router(
        &bff_app,
        Request::post("/auth/riders/v1/auth/login")
            .header("content-type", "application/json")
            .header(BFF_PROOF_HEADER, proof_login)
            .body(Body::from(
                json!({
                    "tenant_id": company,
                    "identifier": "aizhan@example.org",
                    "password": PASSWORD,
                    "client": "browser",
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bff_body}");
    let bff_cookie = Rental::cookie_value(&bff_hdrs, RIDERS.cookie).unwrap();

    // Legacy self-asserted sender header is unconditionally rejected before touching the session.
    let (st, _, _) = send_router(
        &bff_app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={bff_cookie}", RIDERS.cookie))
            .header(LEGACY_SENDER_HEADER, "spoofed")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Valid BFF proof for riders fails on staff (different htu, keys, and schema), then succeeds
    // on riders and rotates the cookie.
    let proof_refresh = sign_bff_sender_proof(
        &rider_bff_key,
        "POST",
        "https://pedal.example/auth/riders/v1/auth/refresh",
        "nonce-refresh-1",
        Utc::now(),
    )
    .unwrap();
    let (st, _, _) = send_router(
        &bff_app,
        Request::post("/auth/staff/v1/auth/refresh")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={bff_cookie}", STAFF.cookie))
            .header(BFF_PROOF_HEADER, &proof_refresh)
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, refreshed_hdrs, refreshed) = send_router(
        &bff_app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={bff_cookie}", RIDERS.cookie))
            .header(BFF_PROOF_HEADER, proof_refresh)
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    let bff_cookie_2 = Rental::cookie_value(&refreshed_hdrs, RIDERS.cookie).unwrap();

    // Unproved refresh of a BFF-bound session must be rejected and close the session as stolen
    // (symmetric Browser/BFF sender-binding), so even a later proved refresh is refused.
    let (st, _, _) = send_router(
        &bff_app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={bff_cookie_2}", RIDERS.cookie))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let proof_after_theft = sign_bff_sender_proof(
        &rider_bff_key,
        "POST",
        "https://pedal.example/auth/riders/v1/auth/refresh",
        "nonce-refresh-2",
        Utc::now(),
    )
    .unwrap();
    let (st, _, _) = send_router(
        &bff_app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={bff_cookie_2}", RIDERS.cookie))
            .header(BFF_PROOF_HEADER, proof_after_theft)
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 9. RentalError transparently delegates Display/Error to HttpAuthError without leaking PII.
    let err = RentalError::from(oxi_auth_axum::HttpAuthError::forbidden(
        "permission_missing",
        "detail for aizhan@example.org",
    ));
    assert_eq!(err.to_string(), "403 permission_missing");
    assert!(!err.to_string().contains("aizhan@example.org"));
}

#[tokio::test]
async fn independent_sites_isolate_hosts_between_schemas() {
    let rental = Rental::open().await;
    let (status, _) = rental.sign_up("aizhan@example.org", 168).await;
    assert_eq!(status, StatusCode::CREATED);

    let rider_sites = Sites::new(vec![
        Site::new("https://riders.pedal.example").unwrap(),
        Site::new("https://app.pedal.example").unwrap(),
    ])
    .unwrap();
    let staff_sites = Sites::new(vec![
        Site::new("https://staff.pedal.example").unwrap(),
        Site::new("https://ops.pedal.example").unwrap(),
    ])
    .unwrap();
    let rider_auth = build_custom_router(
        1,
        "https://riders.pedal.example/auth/riders",
        rider_sites,
        RIDERS.cookie,
        &rental.db.riders,
        Vec::new(),
    )
    .await;
    let staff_auth = build_custom_router(
        2,
        "https://staff.pedal.example/auth/staff",
        staff_sites,
        STAFF.cookie,
        &rental.db.staff,
        Vec::new(),
    )
    .await;
    let app = axum::Router::new()
        .nest(RIDERS.path, build_auth_routes(rider_auth))
        .nest(STAFF.path, build_auth_routes(staff_auth));

    let login_on = |path: &str, host: &str| {
        Request::post(path)
            .header(HOST, host)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "tenant_id": rental.company,
                    "identifier": "aizhan@example.org",
                    "password": PASSWORD,
                    "client": "browser",
                })
                .to_string(),
            ))
            .unwrap()
    };

    // Unknown Host for each schema returns 421 Misdirected Request.
    let (st, _, body) = send_router(
        &app,
        login_on("/auth/staff/v1/auth/login", "riders.pedal.example"),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert_eq!(body["error"], "unknown_site");

    let (st, _, body) = send_router(
        &app,
        login_on("/auth/riders/v1/auth/login", "staff.pedal.example"),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert_eq!(body["error"], "unknown_site");

    // Session opened on riders.pedal.example refreshes ONLY on riders.pedal.example, not on
    // app.pedal.example.
    let (st, hdrs, body) = send_router(
        &app,
        login_on("/auth/riders/v1/auth/login", "riders.pedal.example"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let cookie = Rental::cookie_value(&hdrs, RIDERS.cookie).unwrap();

    let (st, _, _) = send_router(
        &app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header(HOST, "app.pedal.example")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={cookie}", RIDERS.cookie))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = send_router(
        &app,
        Request::post("/auth/riders/v1/auth/refresh")
            .header(HOST, "riders.pedal.example")
            .header("content-type", "application/json")
            .header(COOKIE, format!("{}={cookie}", RIDERS.cookie))
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn shared_host_transaction_rollback_and_error_recovery_leave_pool_clean() {
    let rental = Rental::open().await;
    let company = rental.company;
    // One-connection pool guarantees every subsequent query reuses the exact same backend PID.
    let single: PgPool = rental.pool_as(APP_LOGIN, 1).await;
    let backend_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&single)
        .await
        .unwrap();

    let count_locks = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks
             WHERE pid = $1 AND locktype IN ('advisory', 'tuple', 'transactionid')",
        )
        .bind(backend_pid)
        .fetch_one(&rental.superuser)
        .await
        .unwrap()
    };

    // 1. Domain write + `in_tenant` (`put_places`) + failing second domain write: rolling back
    //    undoes BOTH domain and module rows, releases all locks, and leaves role/tenant clean.
    let doomed_branch = Uuid::now_v7();
    let mut tx = single.begin().await.unwrap();
    sqlx::query("INSERT INTO branch (id, name) VALUES ($1, 'Doomed')")
        .bind(doomed_branch)
        .execute(&mut *tx)
        .await
        .unwrap();
    rental
        .db
        .staff
        .db()
        .in_tenant(&mut tx, company, async |module| {
            put_places(
                module,
                ByServer,
                &[PlaceSpec {
                    id: doomed_branch,
                    parent_id: company,
                    kind: "branch".to_owned(),
                    name: "Doomed".to_owned(),
                }],
                Utc::now(),
            )
            .await
        })
        .await
        .unwrap();
    // Violate foreign key on bike -> domain error after module work succeeded.
    let domain_err = sqlx::query("INSERT INTO bike (id, branch_id) VALUES ($1, $2)")
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(pg_code(Err::<(), _>(domain_err)), "23503");
    tx.rollback().await.unwrap();

    assert_eq!(rental.count("branch").await, 0);
    assert_eq!(rental.db.staff.places_of(company).await.unwrap().len(), 1);
    assert_eq!(count_locks().await, 0, "no advisory/row locks may linger");

    let (user, role, tenant_setting): (String, String, Option<String>) = sqlx::query_as(
        "SELECT current_user::text, current_setting('role'), current_setting('app.tenant_id', true)",
    )
    .fetch_one(&single)
    .await
    .unwrap();
    assert_eq!(user, APP_LOGIN);
    assert_eq!(role, "none");
    assert!(tenant_setting.as_deref().unwrap_or_default().is_empty());

    // 2. Domain write + `in_identity` (`create_member`) + failing `rider_profile` CHECK (height=10)
    //    on implicit drop rollback: both sides roll back cleanly and connection stays usable.
    {
        let mut tx = single.begin().await.unwrap();
        let member = rental
            .db
            .riders
            .db()
            .in_identity(&mut tx, async |module| {
                let now = Utc::now();
                create_member(
                    module,
                    NewPerson {
                        contacts: vec![NewContact::imported(
                            Email::parse("rollback.rider@example.org").unwrap().into(),
                            now,
                        )],
                        ..NewPerson::default()
                    },
                    NewMembership {
                        tenant_id: company,
                        requires_second_factor: false,
                        role: None,
                    },
                    now,
                )
                .await
            })
            .await
            .unwrap();
        let check_err =
            sqlx::query("INSERT INTO rider_profile (person_id, height_cm) VALUES ($1, $2)")
                .bind(member.person_id)
                .bind(10_i16)
                .execute(&mut *tx)
                .await
                .unwrap_err();
        assert_eq!(pg_code(Err::<(), _>(check_err)), "23514");
        // Drop without explicit rollback to exercise sqlx automatic rollback on pool return.
    }
    // Wait briefly for the pool connection drop-rollback to complete by executing on `single`.
    let (user, role, tenant_setting): (String, String, Option<String>) = sqlx::query_as(
        "SELECT current_user::text, current_setting('role'), current_setting('app.tenant_id', true)",
    )
    .fetch_one(&single)
    .await
    .unwrap();
    assert_eq!(user, APP_LOGIN);
    assert_eq!(role, "none");
    assert!(tenant_setting.as_deref().unwrap_or_default().is_empty());
    assert_eq!(rental.count("auth_rider.person").await, 0);
    assert_eq!(rental.count("rider_profile").await, 0);
    assert_eq!(count_locks().await, 0);

    // 3. `oxi-auth-pg` error INSIDE a shared host transaction (`in_tenant` Denied AND
    //    `in_identity` ContactTaken): host handles the error, preserves its own role/tenant_id,
    //    and commits its domain row cleanly without poisoning the pool.
    let kept_branch = Uuid::now_v7();
    let other_tenant = Uuid::now_v7();
    let mut tx = single.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(other_tenant.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO branch (id, name) VALUES ($1, 'Survived')")
        .bind(kept_branch)
        .execute(&mut *tx)
        .await
        .unwrap();

    // `require` fails with Denied (unknown person / missing permission) inside `in_tenant`.
    let denied = rental
        .db
        .staff
        .db()
        .in_tenant(&mut tx, company, async |module| {
            require(
                module,
                Uuid::now_v7(),
                BIKES_HAND_OUT,
                company,
                Confirmation::Absent,
            )
            .await
        })
        .await
        .unwrap_err();
    assert!(
        matches!(denied, AuthError::Denied(_)),
        "expected Denied from require, got {denied:?}"
    );

    // Outer transaction settings are intact after `in_tenant` error recovery.
    let (user_in_tx, tenant_in_tx): (String, String) =
        sqlx::query_as("SELECT current_user::text, current_setting('app.tenant_id')")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(user_in_tx, APP_LOGIN);
    assert_eq!(tenant_in_tx, other_tenant.to_string());

    // Duplicate email inside `in_identity` fails with ContactTaken; outer tx still commits!
    let now = Utc::now();
    let dup_email = Email::parse("kept.rider@example.org").unwrap();
    let created = rental
        .db
        .riders
        .db()
        .in_identity(&mut tx, async |module| {
            create_member(
                module,
                NewPerson {
                    contacts: vec![NewContact::imported(dup_email.clone().into(), now)],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: company,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
        })
        .await
        .unwrap();
    let dup_err = rental
        .db
        .riders
        .db()
        .in_identity(&mut tx, async |module| {
            create_member(
                module,
                NewPerson {
                    contacts: vec![NewContact::imported(dup_email.into(), now)],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: company,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
        })
        .await
        .unwrap_err();
    assert!(
        matches!(dup_err, AuthError::ContactTaken),
        "expected ContactTaken, got {dup_err:?}"
    );
    sqlx::query("INSERT INTO rider_profile (person_id, height_cm) VALUES ($1, $2)")
        .bind(created.person_id)
        .bind(175_i16)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(rental.count("branch").await, 1);
    assert_eq!(rental.count("auth_rider.person").await, 1);
    assert_eq!(rental.count("rider_profile").await, 1);
    assert_eq!(count_locks().await, 0);

    // Final pool health check on the reused single connection.
    let (user, role, tenant_setting): (String, String, Option<String>) = sqlx::query_as(
        "SELECT current_user::text, current_setting('role'), current_setting('app.tenant_id', true)",
    )
    .fetch_one(&single)
    .await
    .unwrap();
    assert_eq!(user, APP_LOGIN);
    assert_eq!(role, "none");
    assert!(tenant_setting.as_deref().unwrap_or_default().is_empty());
    single.close().await;
}
