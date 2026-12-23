//! What the organizations read about a merge.

use oxi_auth_core::ports::{MergeAsker, MergeOrder, MergeStore};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::site::{Site, agreement, allowed};
use super::who::readers;

/// Every entry about merges: organization, action, actor, target, details.
async fn entries(site: &Site) -> Vec<(Uuid, String, Option<Uuid>, Option<Uuid>, Value)> {
    let rows = sqlx::query(
        "SELECT tenant_id, action, actor_id, target_id, details FROM auth_reader.audit_log
         WHERE action LIKE 'auth.member_records_%' ORDER BY at, tenant_id",
    )
    .fetch_all(&site.superuser)
    .await
    .unwrap();
    rows.iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
        .collect()
}

async fn there_and_back(site: &Site, order: MergeOrder) -> Uuid {
    let plan = site.store.plan_merge(order.clone(), allowed()).await;
    let agreed = agreement(plan.unwrap().draft().fingerprint());
    let by = order.by.clone();
    let merged = site.store.merge(order, agreed, allowed()).await.unwrap();
    let id = merged.record.id;
    let plan = site.store.plan_separation(id, by.clone()).await.unwrap();
    let separated = site.store.separate(id, by, plan.fingerprint().clone());
    separated.await.unwrap();
    id
}

#[tokio::test]
async fn every_organization_of_the_joined_record_reads_about_its_own_member() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let membership = async |person: Uuid, organization: Uuid| -> Uuid {
        sqlx::query_scalar(
            "SELECT id FROM auth_reader.membership WHERE person_id = $1 AND tenant_id = $2",
        )
        .bind(person)
        .bind(organization)
        .fetch_one(&site.superuser)
        .await
        .unwrap()
    };
    let [here, there] = site.organizations;
    let own = [
        (here, membership(kept, here).await),
        (there, membership(gone, there).await),
    ];
    let merge = there_and_back(&site, site.order(kept, gone)).await;
    let mut expected = Vec::new();
    for action in ["joined", "separated"] {
        for (organization, membership) in own {
            let details = json!({"merge": merge, "joined_record": gone, "membership": membership});
            let action = format!("auth.member_records_{action}");
            let entry = (organization, action, Some(site.owner), Some(kept), details);
            expected.push(entry);
        }
    }
    assert_eq!(entries(&site).await, expected);
}

/// The person joined it themself.
#[tokio::test]
async fn an_organization_that_knew_only_the_other_record_reads_nothing() {
    let site = Site::start().await;
    let [new, known_there] = readers(&site).await;
    let order = MergeOrder {
        kept: known_there,
        gone: new,
        by: site.themself(&[known_there, new]),
    };
    there_and_back(&site, order).await;
    let entries = entries(&site).await;
    assert_eq!(entries.len(), 2);
    for (organization, _, actor, ..) in entries {
        assert_eq!(
            (organization, actor),
            (site.organizations[0], Some(known_there))
        );
    }
}

/// The owner of Operator decided so. The project is told as usual.
#[tokio::test]
async fn what_operator_does_is_not_in_the_journal() {
    let site = Site::start().await;
    let [kept, gone] = readers(&site).await;
    let by = MergeAsker::Operator {
        key: Uuid::now_v7(),
    };
    there_and_back(&site, MergeOrder { kept, gone, by }).await;
    assert!(entries(&site).await.is_empty());
    let events = "SELECT count(*) FROM event_outbox WHERE event LIKE 'persons_%'";
    assert_eq!(site.number(events).await, 2);
}
