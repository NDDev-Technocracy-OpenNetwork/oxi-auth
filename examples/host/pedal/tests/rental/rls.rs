//! Connecting a project whose transactions are managed by `oxi-auth-rls` 0.1.1.
//!
//! Quoted by `docs/connect.md`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::Email;
use oxi_auth_core::password::PasswordEnrollmentContext;
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PersonNow};
use oxi_auth_core::ports::{
    Actor, AsyncPasswordHasher, NewAssignment, PeopleStore, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::secret::SecretString;
use oxi_auth_pg::AuthDb;
use oxi_auth_pg::store::{hold_person_here, require};
use oxi_auth_rls::{
    LendError, ReadWrite, RlsError, RlsPools, RlsPoolsConfig, RolePoolConfig, TenantId, TenantTx,
};
use pedal::branches::open_branch;
use pedal::database::{APP_LOGIN, STAFF_IDENTITY_LOGIN};
use pedal::permissions::{BIKES_HAND_OUT, BIKES_VIEW, MECHANIC_NAME, VIEWER_NAME};
use pedal::staff::first_owner;
use serde_json::json;
use uuid::Uuid;

use crate::support::Rental;

#[derive(Debug, thiserror::Error)]
enum OrderError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Loan(LendError<AuthError>),
    #[error(transparent)]
    Rls(#[from] RlsError),
    #[error("customer is no longer active")]
    Gone,
}

impl From<LendError<AuthError>> for OrderError {
    fn from(err: LendError<AuthError>) -> Self {
        match err {
            LendError::Borrower(auth) => Self::Auth(auth),
            other => Self::Loan(other),
        }
    }
}

/// Hold the rider inside a `TenantTx` of `oxi-auth-rls`, then write the project's row in the same
/// transaction. The organization comes from the transaction itself (`tenant.as_uuid()`).
async fn write_order(
    tx: TenantTx<'_, ReadWrite>,
    riders: &AuthDb,
    rider_id: Uuid,
) -> Result<Uuid, OrderError> {
    let (mut tx, now) = tx
        .lend_transaction(async |raw, tenant| {
            riders
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    hold_person_here(module, rider_id).await
                })
                .await
        })
        .await?;
    let customer = match now {
        PersonNow::Same { .. } => rider_id,
        PersonNow::Merged { into, .. } => into,
        PersonNow::Leaving { .. } | PersonNow::Erased => return Err(OrderError::Gone),
    };
    let order_id = Uuid::now_v7();
    let tenant_id = tx.tenant_id().as_uuid();
    tx.execute(
        sqlx::query("INSERT INTO rental_order (id, tenant_id, rider_id) VALUES ($1, $2, $3)")
            .bind(order_id)
            .bind(tenant_id)
            .bind(customer),
    )
    .await?;
    tx.commit().await?;
    Ok(order_id)
}

#[tokio::test]
async fn oxi_auth_rls_lends_a_tenant_transaction_to_hold_person_here() {
    let rental = Rental::open().await;
    let (_, rider) = rental.sign_up("dana@example.org", 172).await;
    let rider_id: Uuid = rider["person_id"].as_str().unwrap().parse().unwrap();

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE public.rental_order (
             id uuid PRIMARY KEY,
             tenant_id uuid NOT NULL,
             rider_id uuid NOT NULL REFERENCES auth_rider.person (id)
         );
         ALTER TABLE public.rental_order ENABLE ROW LEVEL SECURITY;
         ALTER TABLE public.rental_order FORCE ROW LEVEL SECURITY;
         CREATE POLICY own_orders ON public.rental_order TO {APP_LOGIN}
             USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
         GRANT SELECT, INSERT ON public.rental_order TO {APP_LOGIN};"
    )))
    .execute(&rental.superuser)
    .await
    .unwrap();

    let app_opts = rental.db.rental.connect_options();
    let dsn = |login: &str| {
        format!(
            "postgres://{login}:test_password@{}:{}/{}",
            app_opts.get_host(),
            app_opts.get_port(),
            rental.name
        )
    };
    let pools = RlsPools::connect(RlsPoolsConfig::new(
        RolePoolConfig::tenant(dsn(APP_LOGIN))
            .unwrap()
            .with_max_connections(2),
        RolePoolConfig::system(dsn(STAFF_IDENTITY_LOGIN))
            .unwrap()
            .with_max_connections(1),
    ))
    .await
    .unwrap();

    let company = TenantId::from_uuid(rental.company).unwrap();
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let order_id = write_order(tx, rental.db.riders.db(), rider_id)
        .await
        .unwrap();
    assert!(!order_id.is_nil());
    assert_eq!(rental.count("public.rental_order").await, 1);

    // A stranger is refused with `AuthError::NotFound` and leaves no row behind.
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let err = write_order(tx, rental.db.riders.db(), Uuid::now_v7())
        .await
        .unwrap_err();
    assert!(
        matches!(err, OrderError::Auth(AuthError::NotFound(_))),
        "{err:?}"
    );
    assert_eq!(rental.count("public.rental_order").await, 1);

    // When a domain write fails AFTER `lend_transaction` held the rider, rolling back releases the
    // `FOR SHARE` lock on `auth_rider.person` and leaves the single-connection pool clean.
    let single = RlsPools::connect(RlsPoolsConfig::new(
        RolePoolConfig::tenant(dsn(APP_LOGIN))
            .unwrap()
            .with_max_connections(1),
        RolePoolConfig::system(dsn(STAFF_IDENTITY_LOGIN))
            .unwrap()
            .with_max_connections(1),
    ))
    .await
    .unwrap();
    let tx = single.begin_tenant_write(company).await.unwrap();
    let (mut tx, now) = tx
        .lend_transaction(async |raw, tenant| {
            rental
                .db
                .riders
                .db()
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    hold_person_here(module, rider_id).await
                })
                .await
        })
        .await
        .unwrap();
    assert!(matches!(now, PersonNow::Same { .. }));
    let dup_err = tx
        .execute(
            sqlx::query("INSERT INTO rental_order (id, tenant_id, rider_id) VALUES ($1, $2, $3)")
                .bind(order_id)
                .bind(rental.company)
                .bind(rider_id),
        )
        .await
        .unwrap_err();
    assert!(matches!(dup_err, RlsError::Database(_)), "{dup_err:?}");
    drop(tx);

    // The `FOR SHARE` lock held during the failed transaction is gone immediately.
    let mut check = rental.superuser.begin().await.unwrap();
    let locked: Uuid = sqlx::query_scalar(
        "SELECT id FROM auth_rider.person WHERE id = $1 FOR NO KEY UPDATE NOWAIT",
    )
    .bind(rider_id)
    .fetch_one(&mut *check)
    .await
    .unwrap();
    assert_eq!(locked, rider_id);
    check.rollback().await.unwrap();

    // The exact same pooled connection in `single` is clean and accepts a new order.
    let tx = single.begin_tenant_write(company).await.unwrap();
    let second = write_order(tx, rental.db.riders.db(), rider_id)
        .await
        .unwrap();
    assert_ne!(second, order_id);
    assert_eq!(rental.count("public.rental_order").await, 2);
}

/// Check the employee's branch right and hold the rider inside one `oxi-auth-rls` `TenantTx`, then
/// write the project's row atomically.
async fn hand_out_order(
    tx: TenantTx<'_, ReadWrite>,
    staff: &AuthDb,
    riders: &AuthDb,
    employee_id: Uuid,
    branch: Uuid,
    rider_id: Uuid,
) -> Result<Uuid, OrderError> {
    let (tx, _) = tx
        .lend_transaction(async |raw, tenant| {
            staff
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    require(
                        module,
                        employee_id,
                        BIKES_HAND_OUT,
                        branch,
                        Confirmation::Absent,
                    )
                    .await
                })
                .await
        })
        .await?;
    write_order(tx, riders, rider_id).await
}

#[tokio::test]
async fn role_template_grants_and_enforces_rights_inside_oxi_auth_rls_transaction() {
    let rental = Rental::open().await;
    let company_uuid = rental.company;
    let riverside = open_branch(&rental.db, company_uuid, "Riverside")
        .await
        .unwrap();
    let station = open_branch(&rental.db, company_uuid, "Station")
        .await
        .unwrap();
    let (_, rider) = rental.sign_up("dana@example.org", 172).await;
    let rider_id: Uuid = rider["person_id"].as_str().unwrap().parse().unwrap();

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE public.rental_order (
             id uuid PRIMARY KEY,
             tenant_id uuid NOT NULL,
             rider_id uuid NOT NULL REFERENCES auth_rider.person (id)
         );
         ALTER TABLE public.rental_order ENABLE ROW LEVEL SECURITY;
         ALTER TABLE public.rental_order FORCE ROW LEVEL SECURITY;
         CREATE POLICY own_orders ON public.rental_order TO {APP_LOGIN}
             USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
         GRANT SELECT, INSERT ON public.rental_order TO {APP_LOGIN};"
    )))
    .execute(&rental.superuser)
    .await
    .unwrap();

    let app_opts = rental.db.rental.connect_options();
    let dsn = |login: &str| {
        format!(
            "postgres://{login}:test_password@{}:{}/{}",
            app_opts.get_host(),
            app_opts.get_port(),
            rental.name
        )
    };
    let pools = RlsPools::connect(RlsPoolsConfig::new(
        RolePoolConfig::tenant(dsn(APP_LOGIN))
            .unwrap()
            .with_max_connections(2),
        RolePoolConfig::system(dsn(STAFF_IDENTITY_LOGIN))
            .unwrap()
            .with_max_connections(1),
    ))
    .await
    .unwrap();

    // Starter roles came from `RoleTemplate` automatically when `found_company` ran.
    let roles = rental.db.staff.roles_of(company_uuid).await.unwrap();
    let mechanic_role = roles.iter().find(|r| r.name == MECHANIC_NAME).unwrap();
    assert_eq!(mechanic_role.permissions, vec![BIKES_HAND_OUT.to_owned()]);
    let viewer_role = roles.iter().find(|r| r.name == VIEWER_NAME).unwrap();
    assert_eq!(viewer_role.permissions, vec![BIKES_VIEW.to_owned()]);

    // Create the first owner and an ordinary employee without any role yet.
    let owner = first_owner(
        &rental.db,
        company_uuid,
        rental.staff_auth.password_gate(),
        "saule@example.org",
        "Saule",
        &SecretString::new("nine quiet harbours in winter"),
    )
    .await
    .unwrap();
    let staff_pw = SecretString::new("silver compass under granite");
    let admitted = rental
        .staff_auth
        .password_gate()
        .admit(
            &staff_pw,
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: Vec::new(),
            },
        )
        .await
        .unwrap();
    let hash = rental
        .staff_auth
        .password_hasher()
        .hash_new_password(admitted)
        .await
        .unwrap();
    let now = chrono::Utc::now();
    let timur = rental
        .db
        .staff
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("timur@example.org").unwrap().into(),
                    now,
                )],
                password_hash: Some(SecretString::new(hash)),
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: company_uuid,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let (status, login) = rental
        .post(
            "/auth/staff/v1/auth/login",
            json!({
                "tenant_id": company_uuid,
                "identifier": "timur@example.org",
                "password": "silver compass under granite",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let token = login["access_token"].as_str().unwrap().to_owned();

    let company = TenantId::from_uuid(company_uuid).unwrap();

    // 1. Before assigning the template role: refused inside `oxi-auth-rls` and over `/v1/auth/can`.
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let err = hand_out_order(
        tx,
        rental.db.staff.db(),
        rental.db.riders.db(),
        timur.person_id,
        riverside,
        rider_id,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OrderError::Auth(AuthError::Denied(_))),
        "{err:?}"
    );
    assert_eq!(rental.count("public.rental_order").await, 0);

    let can_req = Request::post("/auth/staff/v1/auth/can")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "questions": [
                    { "permission": BIKES_HAND_OUT, "place_id": riverside },
                    { "permission": BIKES_VIEW, "place_id": riverside }
                ]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, answer) = rental.send(can_req).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["answers"],
        json!([
            { "allowed": false, "reason": "permission_missing" },
            { "allowed": false, "reason": "permission_missing" }
        ])
    );

    // 2. Owner assigns the pre-seeded `RoleTemplate` ("Mechanic") at Riverside.
    let actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let assignment = rental
        .db
        .staff
        .assign_role(
            company_uuid,
            actor,
            NewAssignment {
                holder: RoleHolder::Member(timur.membership_id),
                role_id: mechanic_role.id,
                place_id: riverside,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    // Over HTTP (mounted via `AuthBuilder` + `build_auth_routes`), both explicit and implied
    // permissions appear at Riverside and stay refused at Station.
    let (status, rights) = rental
        .get(
            &format!("/auth/staff/v1/auth/rights?place_id={riverside}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rights}");
    let perms = rights["permissions"].as_array().unwrap();
    assert!(perms.iter().any(|p| p == BIKES_HAND_OUT), "{rights}");
    assert!(perms.iter().any(|p| p == BIKES_VIEW), "{rights}");

    let can_req = Request::post("/auth/staff/v1/auth/can")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "questions": [
                    { "permission": BIKES_HAND_OUT, "place_id": riverside },
                    { "permission": BIKES_VIEW, "place_id": riverside },
                    { "permission": BIKES_HAND_OUT, "place_id": station }
                ]
            })
            .to_string(),
        ))
        .unwrap();
    let (status, answer) = rental.send(can_req).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["answers"],
        json!([
            { "allowed": true },
            { "allowed": true },
            { "allowed": false, "reason": "permission_missing" }
        ])
    );

    // Inside `oxi-auth-rls 0.1.1`, the atomic permission check + rider hold succeeds at Riverside.
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let order_id = hand_out_order(
        tx,
        rental.db.staff.db(),
        rental.db.riders.db(),
        timur.person_id,
        riverside,
        rider_id,
    )
    .await
    .unwrap();
    assert!(!order_id.is_nil());
    assert_eq!(rental.count("public.rental_order").await, 1);

    // At Station (another branch), `require` denies and rolls back the `oxi-auth-rls` transaction.
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let err = hand_out_order(
        tx,
        rental.db.staff.db(),
        rental.db.riders.db(),
        timur.person_id,
        station,
        rider_id,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OrderError::Auth(AuthError::Denied(_))),
        "{err:?}"
    );
    assert_eq!(rental.count("public.rental_order").await, 1);

    // 3. Revoking the template role takes effect immediately on the next `oxi-auth-rls` transaction.
    rental
        .db
        .staff
        .revoke_assignment(company_uuid, actor, assignment)
        .await
        .unwrap();
    let tx = pools.begin_tenant_write(company).await.unwrap();
    let err = hand_out_order(
        tx,
        rental.db.staff.db(),
        rental.db.riders.db(),
        timur.person_id,
        riverside,
        rider_id,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OrderError::Auth(AuthError::Denied(_))),
        "{err:?}"
    );
    assert_eq!(rental.count("public.rental_order").await, 1);
}
