//! What a merge closes, what it tells, and who sees it.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::merge::{FreshProof, Strength, joined_records};
use oxi_auth_core::ports::{
    MergeAsker, MergeOrder, MergeStore, OutboxStore, PeopleStore, SessionStore,
};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use super::site::{Site, agreement, allowed};
use crate::database_tests::support::{PROJECT_APP, code};
use crate::store::{add_member, merge};

/// Work of an agent handed out by the membership.
async fn hand_out(site: &Site, organization: Uuid, membership: Uuid) -> Uuid {
    let (agent, subject, delegation) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    site.run(format!(
        "INSERT INTO agent (id, tenant_id, name) VALUES ('{agent}', '{organization}', 'agent');
         INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key, last_generation)
         VALUES ('{subject}', '{organization}', '{organization}', 'case', '{subject}', 1);
         INSERT INTO delegation (id, tenant_id, subject_id, generation, delegator_membership_id,
                                 agent_id, permissions, issued_at, expires_at)
         VALUES ('{delegation}', '{organization}', '{subject}', 1, '{membership}', '{agent}',
                 '{{cases.view}}', now(), now() + '1 day');
         UPDATE delegation_subject
         SET active_delegation_id = '{delegation}', active_membership_id = '{membership}',
             active_agent_id = '{agent}'
         WHERE id = '{subject}';"
    ))
    .await;
    delegation
}

async fn end_of(site: &Site, delegation: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT reason FROM auth_reader.delegation_end WHERE delegation_id = $1")
        .bind(delegation)
        .fetch_optional(&site.superuser)
        .await
        .unwrap()
}

#[tokio::test]
async fn sessions_codes_and_work_end_and_the_project_is_told() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let [here, there] = site.organizations;
    let mut tx = site.store.db().identity_write().await.unwrap();
    let also = add_member(&mut tx, gone.person_id, site.ordinary(there), Utc::now()).await;
    let also = tx.finish(also).await.unwrap();
    let of_kept = hand_out(&site, here, kept.membership_id).await;
    let of_gone = [
        hand_out(&site, here, gone.membership_id).await,
        hand_out(&site, there, also.membership_id).await,
    ];
    let remember = |person: Uuid, name: &str| {
        format!(
            "INSERT INTO one_time_codes (id_hash, tenant_id, person_id, channel, purpose,
                                         target_hash, code_hash, attempts_left, expires_at)
             VALUES ('{name}', '{here}', '{person}', 'email', 'sign_in', 't', 'h', 3,
                     now() + '1 day');
             INSERT INTO one_time_values (kind, id_hash, tenant_id, person_id, payload, expires_at)
             VALUES ('step', '{name}', '{here}', '{person}', '{{}}', now() + '1 day');"
        )
    };
    site.run(remember(kept.person_id, "kept")).await;
    site.run(remember(gone.person_id, "gone")).await;
    let kept_session = site.open_session(&kept).await;
    let gone_here_session = site.open_session(&gone).await;
    let gone_there_session = site.open_session(&also).await;
    let epoch = |person: Uuid| {
        let store = &site.store;
        async move {
            let person = store.find_person(person).await.unwrap();
            person.unwrap().security_epoch
        }
    };
    let (kept_epoch, gone_epoch) = (epoch(kept.person_id).await, epoch(gone.person_id).await);

    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    for work in of_gone {
        assert_eq!(end_of(&site, work).await.as_deref(), Some("person_merged"));
    }
    assert_eq!(end_of(&site, of_kept).await, None);
    assert_eq!(epoch(kept.person_id).await, kept_epoch);
    assert_eq!(epoch(gone.person_id).await, gone_epoch + 1);
    for table in ["one_time_codes", "one_time_values"] {
        let left = format!("SELECT count(*) FROM {table}");
        assert_eq!(site.number(left).await, 1, "{table}");
    }
    // `session` rows stay in place (cascading `person_id` on a moved membership), while the
    // growing epochs close every session of `gone` and leave `kept`'s session alive.
    let now = Utc::now();
    assert!(
        site.store
            .check_session(here, kept_session, now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        site.store
            .check_session(here, gone_here_session, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        site.store
            .check_session(there, gone_there_session, now)
            .await
            .unwrap()
            .is_none()
    );
    let moved_owner: Uuid =
        sqlx::query_scalar("SELECT person_id FROM auth_reader.session WHERE id = $1")
            .bind(gone_there_session)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    assert_eq!(moved_owner, kept.person_id);

    let events = site.store.waiting_events(100).await.unwrap();
    let codes: Vec<&str> = events.iter().map(|event| event.event.as_str()).collect();
    assert_eq!(
        codes,
        ["delegation_revoked", "delegation_revoked", "persons_merged"]
    );
    let told = &events[2];
    assert_eq!(told.tenant_id, None);
    assert_eq!(told.body["event"], "persons_merged");
    assert_eq!(
        told.body["merge"],
        Value::from(merged.record.id.to_string())
    );
    assert_eq!(told.body["kept"], Value::from(kept.person_id.to_string()));
    assert_eq!(told.body["gone"], Value::from(gone.person_id.to_string()));
    assert_eq!(told.body["id"], Value::from(told.id.to_string()));

    // The undo: the work rested on rights that are split again, and both sign in anew.
    let work = hand_out(&site, there, also.membership_id).await;
    let by = site.administrator();
    let shown = site.store.plan_separation(merged.record.id, by.clone());
    let shown = shown.await.unwrap();
    let separated = site
        .store
        .separate(merged.record.id, by, shown.fingerprint().clone());
    separated.await.unwrap();
    for ended in [work, of_kept] {
        assert_eq!(
            end_of(&site, ended).await.as_deref(),
            Some("persons_separated")
        );
    }
    assert_eq!(epoch(kept.person_id).await, kept_epoch + 1);
    assert_eq!(epoch(gone.person_id).await, gone_epoch + 2);
    assert!(
        site.store
            .check_session(here, kept_session, Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let returned_owner: Uuid =
        sqlx::query_scalar("SELECT person_id FROM auth_reader.session WHERE id = $1")
            .bind(gone_there_session)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    assert_eq!(returned_owner, gone.person_id);
    let events = site.store.waiting_events(100).await.unwrap();
    assert_eq!(events.last().unwrap().event, "persons_separated");
}

/// External accounts move over as former entrances, return on undo, and may stay open when the
/// person proves them right now.
#[tokio::test]
async fn external_identities_move_as_former_return_on_undo_and_can_stay_open() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let account = Uuid::now_v7();
    site.run(format!(
        "INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject)
         VALUES ('{account}', '{}', 'google', 'https://accounts.google.com', 'sub-gone')",
        gone.person_id
    ))
    .await;

    let read_account = async || -> (Uuid, String) {
        sqlx::query_as("SELECT person_id, use FROM auth_reader.external_identity WHERE id = $1")
            .bind(account)
            .fetch_one(&site.superuser)
            .await
            .unwrap()
    };

    // Merged by administrator: the external account moves to `kept` as `former` and no longer
    // counts as a live sign-in entrance.
    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    assert_eq!(read_account().await, (kept.person_id, "former".to_owned()));

    // Undo brings it back to `gone` as an active sign-in entrance.
    let by = site.administrator();
    let shown = site
        .store
        .plan_separation(merged.record.id, by.clone())
        .await
        .unwrap();
    site.store
        .separate(merged.record.id, by, shown.fingerprint().clone())
        .await
        .unwrap();
    assert_eq!(read_account().await, (gone.person_id, "sign_in".to_owned()));

    // Merged by the person with fresh proof of the external account and `keep_entrances`: it moves
    // to `kept` and stays `sign_in`.
    let by = MergeAsker::Themself {
        proofs: vec![
            FreshProof {
                record: kept.person_id,
                strength: Strength::OneStep,
                entrances: vec![],
            },
            FreshProof {
                record: gone.person_id,
                strength: Strength::OneStep,
                entrances: vec![account],
            },
        ],
        keep_entrances: vec![account],
    };
    let order = MergeOrder {
        kept: kept.person_id,
        gone: gone.person_id,
        by,
    };
    let plan = site
        .store
        .plan_merge(order.clone(), allowed())
        .await
        .unwrap();
    let agreed = agreement(plan.draft().fingerprint());
    site.store.merge(order, agreed, allowed()).await.unwrap();
    assert_eq!(read_account().await, (kept.person_id, "sign_in".to_owned()));
}

/// Merge regression: merging a person whose contact and/or external identity has a pending
/// 7-day `leaves_at` deadline must clear `leaves_at` when transitioning rows to `use = 'former'`
/// (satisfying `contact_leaving` / `external_identity_leaving` CHECK constraints), keep `kept`'s
/// own `leaves_at` untouched, undo cleanly, and preserve `leaves_at` when `keep_entrances` keeps
/// the row active (`use = 'sign_in'`).
#[tokio::test]
async fn scheduled_leaving_contact_and_external_identity_merge_cleanly_and_undo() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let gone_contact: Uuid =
        sqlx::query_scalar("SELECT id FROM auth_reader.contact WHERE person_id = $1")
            .bind(gone.person_id)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    let kept_contact: Uuid =
        sqlx::query_scalar("SELECT id FROM auth_reader.contact WHERE person_id = $1")
            .bind(kept.person_id)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    let gone_account = Uuid::now_v7();
    let kept_account = Uuid::now_v7();
    let deadline = (Utc::now() + Duration::days(7)).trunc_subsecs(6);
    let deadline_sql = deadline.to_rfc3339();
    site.run(format!(
        "UPDATE contact SET leaves_at = '{deadline_sql}' WHERE id IN ('{gone_contact}', '{kept_contact}');
         INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, leaves_at)
         VALUES
           ('{gone_account}', '{}', 'google', 'https://accounts.google.com', 'sub-leaving-gone', '{deadline_sql}'),
           ('{kept_account}', '{}', 'google', 'https://accounts.google.com', 'sub-leaving-kept', '{deadline_sql}');",
        gone.person_id, kept.person_id
    ))
    .await;

    let read_contact = async |id: Uuid| -> (Uuid, String, bool, Option<DateTime<Utc>>) {
        sqlx::query_as(
            "SELECT person_id, use, is_primary, leaves_at FROM auth_reader.contact WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&site.superuser)
        .await
        .unwrap()
    };
    let read_account = async |id: Uuid| -> (Uuid, String, Option<DateTime<Utc>>) {
        sqlx::query_as(
            "SELECT person_id, use, leaves_at FROM auth_reader.external_identity WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&site.superuser)
        .await
        .unwrap()
    };

    // 1. Admin merge transitions `gone`'s leaving contact & external identity to `use = 'former'`
    //    and clears `leaves_at`, without violating `contact_leaving` / `external_identity_leaving`.
    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    assert_eq!(
        read_contact(gone_contact).await,
        (kept.person_id, "former".to_owned(), false, None)
    );
    assert_eq!(
        read_account(gone_account).await,
        (kept.person_id, "former".to_owned(), None)
    );
    // `kept`'s own active entrances keep their scheduled `leaves_at`.
    assert_eq!(
        read_contact(kept_contact).await,
        (kept.person_id, "sign_in".to_owned(), true, Some(deadline))
    );
    assert_eq!(
        read_account(kept_account).await,
        (kept.person_id, "sign_in".to_owned(), Some(deadline))
    );

    // 2. Undo brings `gone`'s contact & external identity back to `gone` as live `sign_in` rows
    //    with `leaves_at = NULL`.
    let by = site.administrator();
    let shown = site
        .store
        .plan_separation(merged.record.id, by.clone())
        .await
        .unwrap();
    site.store
        .separate(merged.record.id, by, shown.fingerprint().clone())
        .await
        .unwrap();
    assert_eq!(
        read_contact(gone_contact).await,
        (gone.person_id, "sign_in".to_owned(), true, None)
    );
    assert_eq!(
        read_account(gone_account).await,
        (gone.person_id, "sign_in".to_owned(), None)
    );

    // 3. Re-schedule `gone`'s external identity to leave, then self-merge with `keep_entrances`:
    //    since it stays `use = 'sign_in'`, its `leaves_at` deadline is preserved while the
    //    unkept leaving contact still transitions cleanly to `former` with `leaves_at = NULL`.
    site.run(format!(
        "UPDATE contact SET leaves_at = '{deadline_sql}' WHERE id = '{gone_contact}';
         UPDATE external_identity SET leaves_at = '{deadline_sql}' WHERE id = '{gone_account}';"
    ))
    .await;
    let order = MergeOrder {
        kept: kept.person_id,
        gone: gone.person_id,
        by: MergeAsker::Themself {
            proofs: vec![
                FreshProof {
                    record: kept.person_id,
                    strength: Strength::OneStep,
                    entrances: vec![],
                },
                FreshProof {
                    record: gone.person_id,
                    strength: Strength::OneStep,
                    entrances: vec![gone_account],
                },
            ],
            keep_entrances: vec![gone_account],
        },
    };
    let plan = site
        .store
        .plan_merge(order.clone(), allowed())
        .await
        .unwrap();
    let agreed = agreement(plan.draft().fingerprint());
    site.store.merge(order, agreed, allowed()).await.unwrap();
    assert_eq!(
        read_contact(gone_contact).await,
        (kept.person_id, "former".to_owned(), false, None)
    );
    assert_eq!(
        read_account(gone_account).await,
        (kept.person_id, "sign_in".to_owned(), Some(deadline))
    );
}

/// The organization works with its own rows and learns nothing about the merge.
#[tokio::test]
async fn an_organization_does_not_see_merges() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    site.merge(kept.person_id, gone.person_id).await.unwrap();
    for sql in [
        "SELECT count(*) FROM person_merge",
        "SELECT count(*) FROM person WHERE merged_into IS NOT NULL",
        "UPDATE person_merge SET undone_at = now()",
        "UPDATE membership SET person_id = person_id",
    ] {
        let here = site.organizations[0];
        let mut tx = site.store.db().tenant_write(here).await.unwrap();
        assert_eq!(
            code(sqlx::query(sql).execute(tx.conn()).await),
            "42501",
            "{sql}"
        );
    }
    // The identity mode finds the merge, marks it as undone, and changes nothing else in it.
    for sql in [
        "UPDATE person_merge SET record = '{}'",
        "UPDATE person_merge SET undo_until = now()",
        "DELETE FROM person_merge",
    ] {
        let mut tx = site.store.db().identity_write().await.unwrap();
        assert_eq!(
            code(sqlx::query(sql).execute(tx.conn()).await),
            "42501",
            "{sql}"
        );
    }
}

/// A chain of three is one person, whichever number is named, and it is undone from the last link.
#[tokio::test]
async fn a_chain_of_three_is_one_person() {
    let site = Site::start().await;
    let mut people = Vec::new();
    for name in ["a", "b", "c"] {
        people.push(site.person(name).await.person_id);
    }
    let [a, b, c] = people[..] else {
        unreachable!()
    };
    let first = site.merge(b, c).await.unwrap().record;
    let second = site.merge(a, b).await.unwrap().record;
    assert!(second.number > first.number);
    let mut absorbed = vec![b, c];
    absorbed.sort_unstable();
    assert_eq!(second.absorbed, absorbed);
    for person in [a, b, c] {
        let merges = site.store.merges_of(person).await.unwrap();
        let ids: Vec<Uuid> = merges.iter().map(|merge| merge.id).collect();
        assert_eq!(ids, [second.id, first.id]);
        let links: Vec<_> = merges.iter().map(crate::store::merges::link).collect();
        let joined = joined_records(person, &links);
        assert_eq!((joined.kept, joined.absorbed), (a, absorbed.clone()));
    }
}

/// The project writes its own rows next to the merge, and a rollback undoes both.
#[tokio::test]
async fn a_project_joins_its_own_rows_in_the_same_transaction() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    site.run(format!(
        "CREATE TABLE public.loan (reader UUID); INSERT INTO public.loan VALUES ('{gone}');
         GRANT SELECT, UPDATE ON public.loan TO {PROJECT_APP}"
    ))
    .await;
    let pool = site.database.pool(PROJECT_APP, 1).await;
    let store = site.database.connect_shared(&site.target, &pool).await;
    let shown = site.plan(kept, gone).await.unwrap();
    let agreed = agreement(shown.draft().fingerprint());
    let before = site.everything().await;
    for commits in [false, true] {
        let mut project = pool.begin().await.unwrap();
        let order = site.order(kept, gone);
        let merged = store
            .db()
            .in_identity(&mut project, async |tx| {
                merge(tx, &order, &agreed, allowed()).await
            })
            .await
            .unwrap();
        sqlx::query("UPDATE public.loan SET reader = $1 WHERE reader = $2")
            .bind(merged.event.kept)
            .bind(merged.event.gone)
            .execute(&mut *project)
            .await
            .unwrap();
        if commits {
            project.commit().await.unwrap();
        } else {
            project.rollback().await.unwrap();
            assert_eq!(site.everything().await, before);
        }
    }
    let reader: Uuid = sqlx::query("SELECT reader FROM public.loan")
        .fetch_one(&site.superuser)
        .await
        .unwrap()
        .get(0);
    assert_eq!(reader, kept);
    let gone = site.store.find_person(gone).await.unwrap().unwrap();
    assert_eq!(gone.merged_into, Some(kept));
}
