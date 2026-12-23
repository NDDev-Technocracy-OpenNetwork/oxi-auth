//! Direct SQL defense-in-depth tests for `SECURITY DEFINER rollback_imported_people`.

use chrono::{Duration, SubsecRound, Utc};
use oxi_auth_core::import::{
    ImportResult, ImportedPerson, ImportedRole, ImportedState, OWNER, RollbackOptions,
    RollbackSkipReason,
};
use oxi_auth_core::ports::{ByServer, ImportStore, MembershipStore, PeopleStore};
use uuid::Uuid;

use super::{World, all_table_row_counts, key, result};

fn bare_record(world: &World, name: &str, role: String) -> ImportedPerson {
    // No contacts or password rows so non-cascading FKs cannot mask SQL precondition refusals.
    let mut record = world.record(name);
    record.contacts.clear();
    record.password = None;
    record.password_version = None;
    record.memberships[0].roles = vec![ImportedRole {
        role,
        place: world.organization,
    }];
    record
}

async fn direct_sql_rollback_err_code(world: &World, batch_id: Uuid, people: &[Uuid]) -> String {
    let mut tx = world.store.db().identity_write().await.unwrap();
    let err = sqlx::query_scalar::<_, i64>("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(people)
        .fetch_one(tx.conn())
        .await
        .expect_err("direct SQL rollback_imported_people must refuse");
    err.as_database_error()
        .and_then(|db_err| db_err.code())
        .unwrap_or_default()
        .into_owned()
}

#[tokio::test]
async fn direct_sql_rollback_refuses_last_permanent_owner_with_23514_and_deletes_nothing() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    let owner_a = bare_record(&world, "sql-owner-a", OWNER.to_owned());
    let owner_b = bare_record(&world, "sql-owner-b", OWNER.to_owned());
    let mut blocked_owner = bare_record(&world, "sql-owner-blocked", OWNER.to_owned());
    blocked_owner.state = ImportedState::Blocked;
    let batch_id = Uuid::now_v7();

    let imported = world
        .store
        .import_people_batch(
            batch_id,
            &key(),
            &[owner_a.clone(), owner_b.clone(), blocked_owner.clone()],
            now,
        )
        .await
        .unwrap();
    assert!(
        imported
            .iter()
            .all(|answer| result(answer) == Some(ImportResult::Created))
    );

    // 1. Attempting to delete both active permanent owners together leaves only a blocked owner,
    //    so SQL must refuse with 23514 and delete zero rows.
    let before_both = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[owner_a.id, owner_b.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_both,
        "refused direct SQL rollback of both active owners must not delete any row"
    );

    // 2. Removing one active permanent owner while the second active permanent owner remains
    //    succeeds directly in SQL and deletes exactly 1 person.
    let mut tx = world.store.db().identity_write().await.unwrap();
    let deleted: i64 = sqlx::query_scalar("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[owner_a.id][..])
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(deleted, 1);
    assert!(world.store.find_person(owner_a.id).await.unwrap().is_none());

    // 3. Removing the sole remaining active permanent owner (`owner_b`) must fail with 23514 even
    //    though `blocked_owner` still exists (a blocked owner cannot cover an active owner).
    let before_last_active = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[owner_b.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_last_active,
        "refused direct SQL rollback of sole active owner must not delete any row"
    );
    assert!(world.store.find_person(owner_b.id).await.unwrap().is_some());

    // 4. Adding a temporary owner (`expires_at IS NOT NULL`) must NOT satisfy the permanent-owner
    //    invariant for removing `owner_b`.
    let temp_owner = bare_record(&world, "sql-owner-temp", OWNER.to_owned());
    let temp_batch = Uuid::now_v7();
    let temp_imported = world
        .store
        .import_people_batch(temp_batch, &key(), std::slice::from_ref(&temp_owner), now)
        .await
        .unwrap();
    assert_eq!(result(&temp_imported[0]), Some(ImportResult::Created));
    sqlx::query(
        "UPDATE auth_reader.role_assignment a
         SET expires_at = $2
         FROM auth_reader.membership m
         WHERE a.tenant_id = m.tenant_id AND a.membership_id = m.id
           AND m.person_id = $1 AND a.is_owner",
    )
    .bind(temp_owner.id)
    .bind(now + Duration::days(7))
    .execute(&superuser)
    .await
    .unwrap();

    let before_with_temp = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[owner_b.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_with_temp,
        "temporary owner must not allow direct SQL rollback of sole permanent owner"
    );

    // 5. Removing `blocked_owner` when an active permanent owner (`owner_b`) stays succeeds;
    //    removing a sole blocked permanent owner in a separate organization refuses with 23514.
    let mut tx = world.store.db().identity_write().await.unwrap();
    let deleted_blocked: i64 = sqlx::query_scalar("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[blocked_owner.id][..])
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(deleted_blocked, 1);

    let solo_org = super::super::support::tenant(&world.store).await;
    let mut sole_blocked = bare_record(&world, "sql-solo-blocked", OWNER.to_owned());
    sole_blocked.state = ImportedState::Blocked;
    sole_blocked.memberships[0].tenant_id = solo_org;
    sole_blocked.memberships[0].roles = vec![ImportedRole {
        role: OWNER.to_owned(),
        place: solo_org,
    }];
    let solo_batch = Uuid::now_v7();
    let solo_imported = world
        .store
        .import_people_batch(solo_batch, &key(), std::slice::from_ref(&sole_blocked), now)
        .await
        .unwrap();
    assert_eq!(result(&solo_imported[0]), Some(ImportResult::Created));

    let before_sole_blocked = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, solo_batch, &[sole_blocked.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_sole_blocked,
        "sole comeback permanent owner must not be deleted by direct SQL rollback"
    );
}

#[tokio::test]
async fn direct_sql_rollback_refuses_bumped_security_epoch_with_23514_and_deletes_nothing() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    let alice = bare_record(&world, "sql-epoch-alice", world.mechanic.to_string());
    let batch_id = Uuid::now_v7();
    let imported = world
        .store
        .import_people_batch(batch_id, &key(), std::slice::from_ref(&alice), now)
        .await
        .unwrap();
    assert_eq!(result(&imported[0]), Some(ImportResult::Created));

    let initial = world.store.find_person(alice.id).await.unwrap().unwrap();
    assert_eq!(initial.security_epoch, 1);
    let signed_in: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT first_signed_in_at FROM auth_reader.person WHERE id = $1")
            .bind(alice.id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(signed_in.is_none());

    // Real sign-out-everywhere bumps `security_epoch` from initial `1` to `2` without signing in.
    let bumped_epoch = world
        .store
        .sign_out_everywhere(alice.id, now + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(bumped_epoch, 2);

    let before_bumped = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[alice.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_bumped,
        "direct SQL rollback must refuse security_epoch > 1 without deleting any row"
    );
    assert!(world.store.find_person(alice.id).await.unwrap().is_some());

    // Even if `imported_person.written` were altered to match epoch 2, SQL still enforces
    // untouched initial `security_epoch = 1` and refuses with 23514.
    sqlx::query(
        "UPDATE auth_reader.imported_person
         SET written = jsonb_set(written, '{epoch}', '2'::jsonb)
         WHERE person_id = $1",
    )
    .bind(alice.id)
    .execute(&superuser)
    .await
    .unwrap();
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[alice.id]).await,
        "23514"
    );
    assert!(world.store.find_person(alice.id).await.unwrap().is_some());

    // A tampered `security_epoch = 0` (below schema DEFAULT 1) is also refused with 23514.
    sqlx::query("UPDATE auth_reader.person SET security_epoch = 0 WHERE id = $1")
        .bind(alice.id)
        .execute(&superuser)
        .await
        .unwrap();
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[alice.id]).await,
        "23514"
    );
    assert!(world.store.find_person(alice.id).await.unwrap().is_some());
}

#[tokio::test]
async fn direct_sql_rollback_acquires_org_queue_and_person_locks_in_order() {
    let world = World::start().await;
    let now = Utc::now().trunc_subsecs(6);

    let alice = bare_record(&world, "sql-lock-alice", world.mechanic.to_string());
    let batch_id = Uuid::now_v7();
    let imported = world
        .store
        .import_people_batch(batch_id, &key(), std::slice::from_ref(&alice), now)
        .await
        .unwrap();
    assert_eq!(result(&imported[0]), Some(ImportResult::Created));

    // 1. Holding the organization rights queue (`rely_on_rights`) blocks a direct SQL
    //    `rollback_imported_people` call until `lock_timeout` (`55P03`), proving the function
    //    acquires the exact same organization advisory lock key.
    let mut org_tx = world
        .store
        .db()
        .tenant_write(world.organization)
        .await
        .unwrap();
    org_tx.rely_on_rights().await.unwrap();

    let mut blocked_by_org = world.store.db().identity_write().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '150ms'")
        .execute(blocked_by_org.conn())
        .await
        .unwrap();
    let org_lock_err = sqlx::query_scalar::<_, i64>("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[alice.id][..])
        .fetch_one(blocked_by_org.conn())
        .await
        .expect_err("direct SQL rollback must wait on the organization queue advisory lock");
    assert_eq!(
        org_lock_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("55P03")
    );
    drop(blocked_by_org);
    org_tx.commit().await.unwrap();

    // 2. Holding `FOR SHARE` on the target `person` row blocks a direct SQL
    //    `rollback_imported_people` call until `lock_timeout` (`55P03`), proving
    //    `person FOR NO KEY UPDATE` is acquired before checks and `DELETE`.
    let mut person_tx = world.store.db().identity_write().await.unwrap();
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR SHARE")
        .bind(alice.id)
        .fetch_one(person_tx.conn())
        .await
        .unwrap();

    let mut blocked_by_person = world.store.db().identity_write().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '150ms'")
        .execute(blocked_by_person.conn())
        .await
        .unwrap();
    let person_lock_err = sqlx::query_scalar::<_, i64>("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[alice.id][..])
        .fetch_one(blocked_by_person.conn())
        .await
        .expect_err("direct SQL rollback must wait on target person row lock");
    assert_eq!(
        person_lock_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("55P03")
    );
    drop(blocked_by_person);
    person_tx.commit().await.unwrap();

    // 3. Holding `FOR KEY SHARE` (used by FK checks) does NOT block `person FOR NO KEY UPDATE`
    //    in the check phase: an ineligible person fails immediately with `23514`, never `55P03`.
    let ineligible = bare_record(&world, "sql-lock-key-share", world.mechanic.to_string());
    let ineligible_batch = Uuid::now_v7();
    let imported_ineligible = world
        .store
        .import_people_batch(
            ineligible_batch,
            &key(),
            std::slice::from_ref(&ineligible),
            now,
        )
        .await
        .unwrap();
    assert_eq!(result(&imported_ineligible[0]), Some(ImportResult::Created));
    world
        .store
        .sign_out_everywhere(ineligible.id, now + Duration::seconds(1))
        .await
        .unwrap();

    let mut fk_tx = world.store.db().identity_write().await.unwrap();
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR KEY SHARE")
        .bind(ineligible.id)
        .fetch_one(fk_tx.conn())
        .await
        .unwrap();

    let mut check_tx = world.store.db().identity_write().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '150ms'")
        .execute(check_tx.conn())
        .await
        .unwrap();
    let key_share_err = sqlx::query_scalar::<_, i64>("SELECT rollback_imported_people($1, $2)")
        .bind(ineligible_batch)
        .bind(&[ineligible.id][..])
        .fetch_one(check_tx.conn())
        .await
        .expect_err("ineligible person under FOR KEY SHARE must fail precondition, not lock");
    assert_eq!(
        key_share_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("23514"),
        "FOR NO KEY UPDATE must not conflict with FOR KEY SHARE before DELETE"
    );
    drop(check_tx);
    fk_tx.commit().await.unwrap();

    // 4. Once locks are released, direct SQL rollback succeeds cleanly.
    let mut ok_tx = world.store.db().identity_write().await.unwrap();
    let deleted: i64 = sqlx::query_scalar("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[alice.id][..])
        .fetch_one(ok_tx.conn())
        .await
        .unwrap();
    ok_tx.commit().await.unwrap();
    assert_eq!(deleted, 1);
    assert!(world.store.find_person(alice.id).await.unwrap().is_none());
}

#[tokio::test]
async fn direct_sql_rollback_refuses_modified_membership_status_epoch_and_version_with_23514() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    let signed_out = bare_record(&world, "sql-mem-signout", world.mechanic.to_string());
    let suspended = bare_record(&world, "sql-mem-suspended", world.mechanic.to_string());
    let mut imported_suspended =
        bare_record(&world, "sql-mem-imp-suspended", world.mechanic.to_string());
    imported_suspended.memberships[0].suspended = true;
    let resumed = bare_record(&world, "sql-mem-resumed", world.mechanic.to_string());
    let version_only = bare_record(&world, "sql-mem-version", world.mechanic.to_string());
    let mut revoked = bare_record(&world, "sql-mem-revoked", world.mechanic.to_string());
    revoked.memberships[0].roles.clear();
    let untouched = world.record("sql-mem-untouched");

    let batch_id = Uuid::now_v7();
    let imported = world
        .store
        .import_people_batch(
            batch_id,
            &key(),
            &[
                signed_out.clone(),
                suspended.clone(),
                imported_suspended.clone(),
                resumed.clone(),
                version_only.clone(),
                revoked.clone(),
                untouched.clone(),
            ],
            now,
        )
        .await
        .unwrap();
    assert!(
        imported
            .iter()
            .all(|answer| result(answer) == Some(ImportResult::Created))
    );

    // 1. `sign_out_here` bumps only `m.session_epoch` to 2 (status remains 'active', version = 1).
    let signed_out_member = world
        .store
        .find_member(world.organization, signed_out.id)
        .await
        .unwrap()
        .unwrap();
    world
        .store
        .sign_out_here(
            world.organization,
            signed_out_member.membership_id,
            now + Duration::seconds(1),
        )
        .await
        .unwrap();
    let (status, epoch, version): (String, i64, i64) = sqlx::query_as(
        "SELECT status, session_epoch, version FROM auth_reader.membership WHERE person_id = $1",
    )
    .bind(signed_out.id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!((status.as_str(), epoch, version), ("active", 2, 1));

    let before_signout = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[signed_out.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_signout,
        "direct SQL rollback must refuse membership session_epoch > 1 without deleting any row"
    );

    // 2. `suspend_member` sets `m.status = 'suspended'`, `m.session_epoch = 2`, `m.version = 2`.
    let suspended_member = world
        .store
        .find_member(world.organization, suspended.id)
        .await
        .unwrap()
        .unwrap();
    world
        .store
        .suspend_member(
            ByServer,
            world.organization,
            suspended_member.membership_id,
            now + Duration::seconds(2),
        )
        .await
        .unwrap();
    let before_suspended = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[suspended.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_suspended,
        "direct SQL rollback must refuse suspended membership without deleting any row"
    );

    // 3. Even a membership imported directly as `suspended` (`session_epoch = 1`, `version = 1`)
    //    is refused solely by `m.status <> 'active'`.
    let (imp_status, imp_epoch, imp_version): (String, i64, i64) = sqlx::query_as(
        "SELECT status, session_epoch, version FROM auth_reader.membership WHERE person_id = $1",
    )
    .bind(imported_suspended.id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        (imp_status.as_str(), imp_epoch, imp_version),
        ("suspended", 1, 1)
    );
    let before_imp_suspended = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[imported_suspended.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_imp_suspended,
        "direct SQL rollback must refuse m.status = 'suspended' even when epoch/version are 1"
    );

    // 4. `suspend_member` followed by `resume_member` returns `status = 'active'` while leaving
    //    `session_epoch = 2` and `version = 3` -> still refused with `23514`.
    let resumed_member = world
        .store
        .find_member(world.organization, resumed.id)
        .await
        .unwrap()
        .unwrap();
    world
        .store
        .suspend_member(
            ByServer,
            world.organization,
            resumed_member.membership_id,
            now + Duration::seconds(3),
        )
        .await
        .unwrap();
    world
        .store
        .resume_member(
            ByServer,
            world.organization,
            resumed_member.membership_id,
            now + Duration::seconds(4),
        )
        .await
        .unwrap();
    let (res_status, res_epoch, res_version): (String, i64, i64) = sqlx::query_as(
        "SELECT status, session_epoch, version FROM auth_reader.membership WHERE person_id = $1",
    )
    .bind(resumed.id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        (res_status.as_str(), res_epoch, res_version),
        ("active", 2, 3)
    );
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[resumed.id]).await,
        "23514"
    );

    // 5. `resume_member` on an active membership bumps ONLY `m.version` to 2 while keeping
    //    `m.status = 'active'` and `m.session_epoch = 1` -> refused solely by `m.version <> 1`.
    let version_only_member = world
        .store
        .find_member(world.organization, version_only.id)
        .await
        .unwrap()
        .unwrap();
    world
        .store
        .resume_member(
            ByServer,
            world.organization,
            version_only_member.membership_id,
            now + Duration::seconds(5),
        )
        .await
        .unwrap();
    let (v_status, v_epoch, v_version): (String, i64, i64) = sqlx::query_as(
        "SELECT status, session_epoch, version FROM auth_reader.membership WHERE person_id = $1",
    )
    .bind(version_only.id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!((v_status.as_str(), v_epoch, v_version), ("active", 1, 2));
    let before_version_only = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[version_only.id]).await,
        "23514"
    );
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_version_only,
        "direct SQL rollback must refuse m.version > 1 without deleting any row"
    );

    // 6. Isolate revoked_at: the active role set stays empty and the membership version
    //    stays at 1. Going through revoke_assignment would also bump that version.
    let revoked_at = now + Duration::seconds(6);
    let assignment = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO auth_reader.role_assignment
             (id, tenant_id, membership_id, role_id, place_id, created_at, revoked_at)
         SELECT $1, tenant_id, id, $2, tenant_id, $3, $4
         FROM auth_reader.membership WHERE person_id = $5",
    )
    .bind(assignment)
    .bind(world.mechanic)
    .bind(now)
    .bind(revoked_at)
    .bind(revoked.id)
    .execute(&superuser)
    .await
    .unwrap();
    let before = world.contents().await;
    let counts = all_table_row_counts(&superuser).await;
    assert_eq!(
        direct_sql_rollback_err_code(&world, batch_id, &[revoked.id]).await,
        "23514"
    );
    assert!(world.contents().await == before);

    // Both previews and the default rollback must leave even the eligible person intact.
    let protected = [
        signed_out.id,
        suspended.id,
        imported_suspended.id,
        resumed.id,
        version_only.id,
        revoked.id,
    ];
    for (dry_run, skip_active) in [(true, false), (true, true), (false, false), (false, true)] {
        let options = RollbackOptions {
            dry_run,
            skip_active,
        };
        let report = world
            .store
            .rollback_import_batch(batch_id, &key(), options, revoked_at)
            .await
            .unwrap();
        assert_eq!(report.batch_id, batch_id);
        assert_eq!(report.dry_run, dry_run);
        assert_eq!(report.aborted, !skip_active);
        assert_eq!(report.found, 7);
        assert_eq!(report.eligible, 1);
        assert_eq!(report.skipped_active.len(), protected.len());
        for id in protected {
            let entry = report
                .skipped_active
                .iter()
                .find(|item| item.person_id == id)
                .expect("changed membership missing from skipped_active");
            assert_eq!(
                entry.reasons,
                [RollbackSkipReason::MembershipsOrActivityChanged].into(),
                "{options:?}"
            );
        }
        if dry_run || !skip_active {
            assert_eq!(report.rolled_back, 0);
            assert_eq!(all_table_row_counts(&superuser).await, counts);
            assert!(world.contents().await == before, "{options:?} changed data");
        } else {
            assert_eq!(report.rolled_back, 1);
        }
    }
    for skipped_id in protected {
        assert!(world.store.find_person(skipped_id).await.unwrap().is_some());
    }
    let stored_revocation: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT revoked_at FROM auth_reader.role_assignment WHERE id = $1")
            .bind(assignment)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(stored_revocation, revoked_at);
    assert!(
        world
            .store
            .find_person(untouched.id)
            .await
            .unwrap()
            .is_none()
    );
}
