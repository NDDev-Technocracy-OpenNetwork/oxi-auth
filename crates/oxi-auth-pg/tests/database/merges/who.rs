//! Who may merge, by the rows of the tables.

use chrono::Utc;
use oxi_auth_core::merge::{MergeError, RefusalAnswer, RefusalCause};
use oxi_auth_core::ports::{Actor, MergeAsker, MergeOrder, MergeStore, PeopleStore};
use oxi_auth_core::rights::{Confirmation, DenialAnswer, auth};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::site::{Site, agreement, allowed};
use crate::store::add_member;

fn why<T: std::fmt::Debug>(result: AuthResult<T>) -> (RefusalAnswer, RefusalCause) {
    match result {
        Err(AuthError::NotMerged(error)) => match *error {
            MergeError::Refused(refusal) => (refusal.for_caller(), refusal.for_journal().clone()),
            other => panic!("{other:?}"),
        },
        other => panic!("not refused: {other:?}"),
    }
}

fn asker(person_id: Uuid, confirmation: Confirmation) -> MergeAsker {
    MergeAsker::Administrator {
        actor: Actor {
            person_id,
            confirmation,
            session: None,
        },
        second_factor: true,
    }
}

/// Two readers. The second one is known in the other organization too.
pub async fn readers(site: &Site) -> [Uuid; 2] {
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let there = site.ordinary(site.organizations[1]);
    let mut tx = site.store.db().identity_write().await.unwrap();
    let also = add_member(&mut tx, gone.person_id, there, Utc::now()).await;
    tx.finish(also).await.unwrap();
    [kept.person_id, gone.person_id]
}

#[tokio::test]
async fn an_administrator_manages_people_everywhere_both_records_are() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let clerk = site.person("clerk").await;
    let [here, there] = site.organizations;
    let order = |by| MergeOrder { kept, gone, by };
    let plan = async |by| site.store.plan_merge(order(by), allowed()).await;
    let fresh = || asker(clerk.person_id, Confirmation::Fresh);

    // Neither rights here nor there. The refusal names the place only for the journal.
    let (answer, cause) = why(plan(fresh()).await);
    assert_eq!(answer, RefusalAnswer::RightsMissing);
    assert!(
        matches!(cause, RefusalCause::NoRightsIn { .. }),
        "{cause:?}"
    );

    // May manage people here, and the second record is in the other organization as well.
    let role = Uuid::now_v7();
    site.run(format!(
        "INSERT INTO role (id, tenant_id, name, permissions)
         VALUES ('{role}', '{here}', 'Clerk', '{{{}}}');
         INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         VALUES (uuidv7(), '{here}', '{}', '{role}', '{here}')",
        auth::MEMBERS_MANAGE,
        clerk.membership_id
    ))
    .await;
    let (answer, cause) = why(plan(fresh()).await);
    assert_eq!(answer, RefusalAnswer::RightsMissing);
    assert_eq!(
        cause,
        RefusalCause::NoRightsIn {
            organization: there
        }
    );
    // The owner of both does it, after a fresh confirmation.
    let stale = plan(asker(site.owner, Confirmation::Absent)).await;
    let Err(AuthError::Denied(denial)) = stale else {
        panic!("{stale:?}");
    };
    assert_eq!(denial.for_caller(), DenialAnswer::ConfirmationRequired);
    plan(asker(site.owner, Confirmation::Fresh)).await.unwrap();

    // If the target organization requires a second factor for the administrator, a session without
    // verified MFA is refused with `ConfirmationRequired` (while a non-admin still sees `NoRightsIn`).
    site.run(format!(
        "UPDATE membership SET requires_second_factor = true
         WHERE tenant_id = '{there}' AND person_id = '{}'",
        site.owner
    ))
    .await;
    let no_mfa = MergeAsker::Administrator {
        actor: Actor {
            person_id: site.owner,
            confirmation: Confirmation::Fresh,
            session: None,
        },
        second_factor: false,
    };
    let refused = plan(no_mfa).await;
    let Err(AuthError::Denied(denial)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(denial.for_caller(), DenialAnswer::ConfirmationRequired);
    plan(asker(site.owner, Confirmation::Fresh)).await.unwrap();
}

#[tokio::test]
async fn operator_joins_and_separates_without_a_membership_anywhere() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let by = MergeAsker::Operator {
        key: Uuid::now_v7(),
    };
    let order = MergeOrder {
        kept,
        gone,
        by: by.clone(),
    };
    let plan = site.store.plan_merge(order.clone(), allowed()).await;
    let agreed = agreement(plan.unwrap().draft().fingerprint());
    let merged = site.store.merge(order, agreed, allowed()).await.unwrap();
    let id = merged.record.id;
    let plan = site.store.plan_separation(id, by.clone()).await.unwrap();
    let separated = site.store.separate(id, by, plan.fingerprint().clone());
    separated.await.unwrap();
    let gone = site.store.find_person(gone).await.unwrap().unwrap();
    assert_eq!(gone.merged_into, None);
}

/// A person proves both records. An address of somebody else is not one of theirs.
#[tokio::test]
async fn a_person_joins_what_they_have_proved() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    for proved in [vec![], vec![kept], vec![gone]] {
        let order = MergeOrder {
            kept,
            gone,
            by: site.themself(&proved),
        };
        let (answer, _) = why(site.store.plan_merge(order, allowed()).await);
        assert_eq!(answer, RefusalAnswer::ProofNeeded, "{proved:?}");
    }
    let order = MergeOrder {
        kept,
        gone,
        by: site.themself(&[kept, gone]),
    };
    let plan = site.store.plan_merge(order.clone(), allowed()).await;
    let agreed = agreement(plan.unwrap().draft().fingerprint());
    site.store.merge(order, agreed, allowed()).await.unwrap();
}

/// Whoever remembers a membership by its counters asks again: tokens and stored rights.
#[tokio::test]
async fn every_membership_of_a_merge_counts_on() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let [here, there] = site.organizations;
    let counters = async |person: Uuid, organization: Uuid| {
        let row: (i64, i64) = sqlx::query_as(
            "SELECT version, session_epoch FROM auth_reader.membership
             WHERE person_id = $1 AND tenant_id = $2",
        )
        .bind(person)
        .bind(organization)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        row
    };
    assert_eq!(counters(gone, there).await, (1, 1));
    let merged = site.merge(kept, gone).await.unwrap();
    // It moved: sessions opened by the other record must not come alive with it.
    assert_eq!(counters(kept, there).await, (2, 2));
    // It ended, and the one that stays may have gained rights but signs nobody out.
    assert_eq!(counters(gone, here).await, (2, 2));
    assert_eq!(counters(kept, here).await, (2, 1));
    let by = site.administrator();
    let id = merged.record.id;
    let plan = site.store.plan_separation(id, by.clone()).await.unwrap();
    let separated = site.store.separate(id, by, plan.fingerprint().clone());
    separated.await.unwrap();
    assert_eq!(counters(gone, there).await, (3, 3));
    assert_eq!(counters(gone, here).await, (3, 3));
}

#[tokio::test]
async fn a_merge_nobody_knows_is_not_found() {
    let site = Site::start().await;
    let by = site.administrator();
    let undo = site.store.plan_separation(Uuid::now_v7(), by.clone()).await;
    assert!(matches!(undo, Err(AuthError::NotFound(_))), "{undo:?}");
    let known = site.person("known").await.person_id;
    for (kept, gone) in [(known, Uuid::now_v7()), (Uuid::now_v7(), known)] {
        let merged = site.plan(kept, gone).await;
        assert!(matches!(merged, Err(AuthError::NotFound(_))), "{merged:?}");
    }
    let (_, cause) = why(site.plan(known, known).await);
    assert_eq!(cause, RefusalCause::SameRecord);
}

/// On undo in a shared organization, `kept`'s membership `version` and `updated_at` must advance
/// whenever a role or personal row moves back off `kept`, a deny is copied onto `kept`, or a row
/// granted after the merge is revoked on `kept`.
#[tokio::test]
async fn undo_bumps_version_and_updated_at_when_kept_rights_change() {
    let site = Site::start().await;
    let here = site.organizations[0];
    let stamp = async |person: Uuid| -> (i64, chrono::DateTime<Utc>) {
        sqlx::query_as(
            "SELECT version, updated_at FROM auth_reader.membership
             WHERE person_id = $1 AND tenant_id = $2",
        )
        .bind(person)
        .bind(here)
        .fetch_one(&site.superuser)
        .await
        .unwrap()
    };

    // 1. Role assignment and personal addition return from `kept` to `gone` while `kept`'s status
    // stays `active`: `kept`'s `version` and `updated_at` must still advance on undo.
    let (kept, gone) = (
        site.person("kept-role").await,
        site.person("gone-role").await,
    );
    let role = Uuid::now_v7();
    site.run(format!(
        "INSERT INTO role (id, tenant_id, name, permissions)
         VALUES ('{role}', '{here}', 'Viewer', '{{cases.view}}');
         INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         VALUES (uuidv7(), '{here}', '{}', '{role}', '{here}');
         INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id)
         VALUES (uuidv7(), '{here}', '{}', 'money.pay', 'add', '{here}');",
        gone.membership_id, gone.membership_id
    ))
    .await;
    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    let (v_merged, t_merged) = stamp(kept.person_id).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let by = site.administrator();
    let plan = site
        .store
        .plan_separation(merged.record.id, by.clone())
        .await
        .unwrap();
    site.store
        .separate(merged.record.id, by.clone(), plan.fingerprint().clone())
        .await
        .unwrap();
    let (v_undone, t_undone) = stamp(kept.person_id).await;
    assert_eq!(
        v_undone,
        v_merged + 1,
        "role/personal return bumps kept version"
    );
    assert!(
        t_undone > t_merged,
        "role/personal return advances updated_at"
    );

    // 2. Deny copied onto `kept` on undo (because `kept` gained a new role after the merge while
    // `gone` had a pre-merge deny) bumps `kept`'s `version` and `updated_at`.
    let (kept2, gone2) = (
        site.person("kept-deny").await,
        site.person("gone-deny").await,
    );
    site.run(format!(
        "INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id)
         VALUES (uuidv7(), '{here}', '{}', 'money.pay', 'deny', '{here}');",
        gone2.membership_id
    ))
    .await;
    let merged2 = site.merge(kept2.person_id, gone2.person_id).await.unwrap();
    site.run(format!(
        "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         VALUES (uuidv7(), '{here}', '{}', '{role}', '{here}');",
        kept2.membership_id
    ))
    .await;
    let (v_merged2, t_merged2) = stamp(kept2.person_id).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let plan2 = site
        .store
        .plan_separation(merged2.record.id, by.clone())
        .await
        .unwrap();
    assert_eq!(plan2.copies().len(), 1);
    site.store
        .separate(merged2.record.id, by.clone(), plan2.fingerprint().clone())
        .await
        .unwrap();
    let (v_undone2, t_undone2) = stamp(kept2.person_id).await;
    assert_eq!(v_undone2, v_merged2 + 1, "copy_denies bumps kept version");
    assert!(t_undone2 > t_merged2, "copy_denies advances updated_at");

    // 3. Post-merge role revoked on undo when `kept` was `ended` before the merge: `revoke_rows`
    // bumps `kept`'s `version` and `updated_at` cleanly once. `kept3` stays active in `there` so an
    // administrator may merge it.
    let (kept3, gone3) = (site.person("kept-rev").await, site.person("gone-rev").await);
    let mut tx = site.store.db().identity_write().await.unwrap();
    let other = add_member(
        &mut tx,
        kept3.person_id,
        site.ordinary(site.organizations[1]),
        Utc::now(),
    )
    .await;
    tx.finish(other).await.unwrap();
    site.run(format!(
        "UPDATE membership SET status = 'ended', ended_at = now(), status_changed_at = now()
         WHERE id = '{}' AND tenant_id = '{here}';",
        kept3.membership_id
    ))
    .await;
    let merged3 = site.merge(kept3.person_id, gone3.person_id).await.unwrap();
    site.run(format!(
        "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         VALUES (uuidv7(), '{here}', '{}', '{role}', '{here}');",
        kept3.membership_id
    ))
    .await;
    let (v_merged3, t_merged3) = stamp(kept3.person_id).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let plan3 = site
        .store
        .plan_separation(merged3.record.id, by.clone())
        .await
        .unwrap();
    assert_eq!(plan3.revokes().len(), 1);
    site.store
        .separate(merged3.record.id, by, plan3.fingerprint().clone())
        .await
        .unwrap();
    let (v_undone3, t_undone3) = stamp(kept3.person_id).await;
    assert_eq!(v_undone3, v_merged3 + 1, "revoke_rows bumps kept version");
    assert!(t_undone3 > t_merged3, "revoke_rows advances updated_at");
}

/// A merge record written by a future incompatible format (`format: 2` with an unknown schema)
/// must fail cleanly with `RefusalCause::UnknownFormat` (`409 update_needed`), never `500
/// serialization_error`.
#[tokio::test]
async fn future_merge_record_format_returns_update_needed_without_deserializing() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let merged = site.merge(kept, gone).await.unwrap();
    let id = merged.record.id;

    site.run(format!(
        "UPDATE person_merge
         SET record = '{{\"format\": 2, \"future_schema\": true}}'::jsonb
         WHERE id = '{id}'"
    ))
    .await;

    let by = site.administrator();
    let (answer, cause) = why(site.store.plan_separation(id, by.clone()).await);
    assert_eq!(answer, RefusalAnswer::UpdateNeeded);
    assert_eq!(cause, RefusalCause::UnknownFormat { format: 2 });

    let fake_fp: oxi_auth_core::merge::Fingerprint = serde_json::from_str("\"fp\"").unwrap();
    let (answer, cause) = why(site.store.separate(id, by, fake_fp).await);
    assert_eq!(answer, RefusalAnswer::UpdateNeeded);
    assert_eq!(cause, RefusalCause::UnknownFormat { format: 2 });
}
