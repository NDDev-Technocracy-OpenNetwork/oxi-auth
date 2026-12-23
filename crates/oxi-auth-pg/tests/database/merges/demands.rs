//! What a membership consists of, and what a merge does with every part.

use std::collections::BTreeMap;

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::merge::{MergeError, RefusalAnswer, RefusalCause, SignIn, Strength};
use oxi_auth_core::ports::{MembershipStore, MergeStore, PeopleStore, SessionStore};
use uuid::Uuid;

use super::site::Site;
use super::who::readers;
use crate::store::add_member;
use crate::store::merges::ways_in;

/// What a merge does with a column of `membership` in an organization of both records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// The number, the organization, the person: the row stays itself.
    Itself,
    /// Decided by the states of both.
    State,
    /// Grows, so that tokens and stored rights are asked for again.
    Counts,
    Written,
    /// A demand on the member: the stricter of two stays, see `oxi_auth_core::merge::Limits`.
    /// The value is what the demand looks like.
    Stricter(&'static str),
}

const RULES: [(&str, Rule); 13] = [
    ("id", Rule::Itself),
    ("tenant_id", Rule::Itself),
    ("person_id", Rule::Itself),
    ("status", Rule::State),
    ("status_changed_at", Rule::State),
    ("ended_at", Rule::State),
    ("version", Rule::Counts),
    ("session_epoch", Rule::Counts),
    ("requires_second_factor", Rule::Stricter("true")),
    ("only_from_trusted", Rule::Stricter("true")),
    (
        "recovery_pending_since",
        Rule::Stricter("'2026-01-01 00:00:00+00'::timestamptz"),
    ),
    ("created_at", Rule::Written),
    ("updated_at", Rule::Written),
];

/// A new column of `membership` fails here until somebody decides what a merge does with it. If it
/// limits what the member may do, it belongs to `Limits` and is `Stricter` here: otherwise a role
/// goes over to a membership without the demand it was given under.
#[tokio::test]
async fn every_column_of_a_membership_has_a_rule() {
    let site = Site::start().await;
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns
         WHERE table_schema = 'auth_reader' AND table_name = 'membership' ORDER BY 1",
    )
    .fetch_all(&site.superuser)
    .await
    .unwrap();
    let rules: BTreeMap<&str, Rule> = RULES.into_iter().collect();
    let known: Vec<&str> = rules.keys().copied().collect();
    assert_eq!(columns, known);
}

#[tokio::test]
async fn the_stricter_demand_stays_and_the_undo_returns_the_former_one() {
    let demands = RULES.iter().filter_map(|(column, rule)| match rule {
        Rule::Stricter(value) => Some((*column, *value)),
        _ => None,
    });
    for (column, strict) in demands {
        let site = Site::start().await;
        let [kept, gone] = readers(&site).await;
        let [here, there] = site.organizations;
        let of =
            |person: Uuid, org: Uuid| format!("person_id = '{person}' AND tenant_id = '{org}'");
        let demand = |person: Uuid, org: Uuid| {
            format!(
                "UPDATE membership SET {column} = {strict} WHERE {}",
                of(person, org)
            )
        };
        let demanded = async |person: Uuid, org: Uuid| {
            let strict = format!(
                "{column} IS NOT DISTINCT FROM {strict} AND {}",
                of(person, org)
            );
            site.number(format!("SELECT count(*) FROM membership WHERE {strict}"))
                .await
                == 1
        };
        site.run(demand(gone, here)).await;
        site.run(demand(gone, there)).await;
        for later in [false, true] {
            let kept_member = site.store.find_member(here, kept).await.unwrap().unwrap();
            // A membership waiting for recovery confirmation refuses new sessions outright.
            let kept_session = if kept_member.recovery_pending_since.is_none() {
                Some(site.open_session(&kept_member).await)
            } else {
                None
            };
            let epoch_before = site
                .store
                .find_person(kept)
                .await
                .unwrap()
                .unwrap()
                .security_epoch;

            let merged = site.merge(kept, gone).await.unwrap();
            assert!(demanded(kept, here).await, "{column} in shared org");
            assert!(demanded(kept, there).await, "{column} in moved org");
            // When the shared membership became stricter, `kept`'s existing session is closed so
            // a single-step session cannot gain a role that required stricter conditions.
            let epoch_after = site
                .store
                .find_person(kept)
                .await
                .unwrap()
                .unwrap()
                .security_epoch;
            if !later {
                assert_eq!(epoch_after, epoch_before + 1, "{column}");
                if let Some(session) = kept_session {
                    let live = site
                        .store
                        .check_session(here, session, Utc::now())
                        .await
                        .unwrap();
                    assert!(live.is_none(), "{column} must close kept session");
                }
            } else {
                assert_eq!(epoch_after, epoch_before, "{column}");
                if let Some(session) = kept_session {
                    let live = site
                        .store
                        .check_session(here, session, Utc::now())
                        .await
                        .unwrap();
                    assert!(live.is_some(), "{column} unchanged keeps session");
                }
            }

            let by = site.administrator();
            let id = merged.record.id;
            let undo = site.store.plan_separation(id, by.clone()).await.unwrap();
            let undone = site.store.separate(id, by, undo.fingerprint().clone());
            undone.await.unwrap();
            assert_eq!(demanded(kept, here).await, later, "{column}");
            assert!(demanded(gone, here).await, "{column}");
            assert!(demanded(gone, there).await, "{column}");
            // The second time the one who stays had the demand already.
            site.run(demand(kept, here)).await;
        }
    }
}

/// Every combination of `only_from_trusted` and `recovery_pending_since` on real PostgreSQL:
/// merge chooses the stricter value (`true`, non-null / earlier timestamp) and undo restores
/// each record's original value (while preserving post-merge changes).
#[tokio::test]
async fn only_from_trusted_and_recovery_pending_merge_and_undo_all_combinations() {
    let site = Site::start().await;
    let [here, _] = site.organizations;
    let read_limits = async |person: Uuid| -> (bool, Option<DateTime<Utc>>) {
        sqlx::query_as(
            "SELECT only_from_trusted, recovery_pending_since
             FROM auth_reader.membership
             WHERE tenant_id = $1 AND person_id = $2",
        )
        .bind(here)
        .bind(person)
        .fetch_one(&site.superuser)
        .await
        .unwrap()
    };
    let set_limits = async |person: Uuid, trusted: bool, pending: Option<DateTime<Utc>>| {
        sqlx::query(
            "UPDATE auth_reader.membership
             SET only_from_trusted = $3, recovery_pending_since = $4
             WHERE tenant_id = $1 AND person_id = $2",
        )
        .bind(here)
        .bind(person)
        .bind(trusted)
        .bind(pending)
        .execute(&site.superuser)
        .await
        .unwrap();
    };

    // 1. All 4 combinations of `only_from_trusted`.
    for (idx, (kept_trusted, gone_trusted)) in
        [(false, false), (false, true), (true, false), (true, true)]
            .into_iter()
            .enumerate()
    {
        let kept = site.person(&format!("kept-trusted-{idx}")).await.person_id;
        let gone = site.person(&format!("gone-trusted-{idx}")).await.person_id;
        set_limits(kept, kept_trusted, None).await;
        set_limits(gone, gone_trusted, None).await;

        let merged = site.merge(kept, gone).await.unwrap();
        let expected = kept_trusted || gone_trusted;
        assert_eq!(
            read_limits(kept).await.0,
            expected,
            "merge ({kept_trusted}, {gone_trusted})"
        );
        assert_eq!(read_limits(gone).await.0, gone_trusted);

        let by = site.administrator();
        let id = merged.record.id;
        let undo = site.store.plan_separation(id, by.clone()).await.unwrap();
        site.store
            .separate(id, by, undo.fingerprint().clone())
            .await
            .unwrap();
        assert_eq!(
            read_limits(kept).await.0,
            kept_trusted,
            "undo kept ({kept_trusted}, {gone_trusted})"
        );
        assert_eq!(
            read_limits(gone).await.0,
            gone_trusted,
            "undo gone ({kept_trusted}, {gone_trusted})"
        );
    }

    // 2. All combinations of `recovery_pending_since` (None/Some, earlier vs later).
    let earlier = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
    let later = earlier + TimeDelta::hours(2);
    for (idx, (kept_pending, gone_pending, expected)) in [
        (None, None, None),
        (None, Some(later), Some(later)),
        (Some(later), None, Some(later)),
        (Some(earlier), Some(later), Some(earlier)),
        (Some(later), Some(earlier), Some(earlier)),
    ]
    .into_iter()
    .enumerate()
    {
        let kept = site.person(&format!("kept-pending-{idx}")).await.person_id;
        let gone = site.person(&format!("gone-pending-{idx}")).await.person_id;
        set_limits(kept, false, kept_pending).await;
        set_limits(gone, false, gone_pending).await;

        let merged = site.merge(kept, gone).await.unwrap();
        assert_eq!(
            read_limits(kept).await.1,
            expected,
            "merge ({kept_pending:?}, {gone_pending:?})"
        );
        assert_eq!(read_limits(gone).await.1, gone_pending);

        let by = site.administrator();
        let id = merged.record.id;
        let undo = site.store.plan_separation(id, by.clone()).await.unwrap();
        site.store
            .separate(id, by, undo.fingerprint().clone())
            .await
            .unwrap();
        assert_eq!(
            read_limits(kept).await.1,
            kept_pending,
            "undo kept ({kept_pending:?}, {gone_pending:?})"
        );
        assert_eq!(
            read_limits(gone).await.1,
            gone_pending,
            "undo gone ({kept_pending:?}, {gone_pending:?})"
        );
    }

    // 3. Post-merge tightening on `only_from_trusted` and `recovery_pending_since` propagates to both on undo.
    let kept = site.person("kept-post").await.person_id;
    let gone = site.person("gone-post").await.person_id;
    set_limits(kept, false, None).await;
    set_limits(gone, false, None).await;
    let merged = site.merge(kept, gone).await.unwrap();
    let post = earlier + TimeDelta::hours(5);
    set_limits(kept, true, Some(post)).await;

    let by = site.administrator();
    let id = merged.record.id;
    let undo = site.store.plan_separation(id, by.clone()).await.unwrap();
    site.store
        .separate(id, by, undo.fingerprint().clone())
        .await
        .unwrap();
    assert_eq!(read_limits(kept).await, (true, Some(post)));
    assert_eq!(read_limits(gone).await, (true, Some(post)));
}

/// Real tables for TOTP, passkeys, contacts, and external accounts drive `ways_in` and the
/// sign-in strength check of a merge.
#[tokio::test]
async fn ways_in_reads_totp_passkeys_and_external_accounts() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let (kept, gone) = (kept.person_id, gone.person_id);
    let check_ways = async || {
        let mut tx = site.store.db().identity_read().await.unwrap();
        let map = ways_in(&mut tx, [kept, gone]).await.unwrap();
        tx.commit().await.unwrap();
        map
    };

    // Baseline: both have verified email contacts, no TOTP, no passkey.
    let map = check_ways().await;
    assert_eq!(
        map[&kept],
        SignIn {
            one_step: true,
            two_steps: false,
            passkey: false,
        }
    );

    // Give `gone` TOTP and `kept` a revoked passkey: `gone` is Strong, `kept` stays OneStep and
    // has `passkey = false`, so merging `gone` into `kept` is refused.
    site.run(format!(
        "INSERT INTO totp_active (person_id, credential_version, algorithm, encrypted_seed,
                                  recovery_code_hashes)
         VALUES ('{gone}', 1, 'SHA1', '{{}}', '[]');
         INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, label, revoked_at)
         VALUES (uuidv7(), '{kept}', 'example.org', 'revoked-key', '{{}}', 'old', now());"
    ))
    .await;
    let map = check_ways().await;
    assert_eq!(
        map[&gone],
        SignIn {
            one_step: false,
            two_steps: true,
            passkey: false,
        }
    );
    assert!(!map[&kept].passkey);
    let refused = site.plan(kept, gone).await;
    match refused {
        Err(AuthError::NotMerged(err)) => match *err {
            MergeError::Refused(refusal) => {
                assert_eq!(refusal.for_caller(), RefusalAnswer::SwapOrStrengthenSignIn);
                assert_eq!(
                    *refusal.for_journal(),
                    RefusalCause::WeakerSignIn {
                        kept: Strength::OneStep,
                        gone: Strength::Strong,
                    }
                );
            }
            other => panic!("unexpected merge error: {other:?}"),
        },
        other => panic!("expected WeakerSignIn refusal, got {other:?}"),
    }

    // Add an active passkey to `kept`: `passkey` becomes true, still OneStep without TOTP.
    site.run(format!(
        "INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, label)
         VALUES (uuidv7(), '{kept}', 'example.org', 'live-key', '{{}}', 'live');"
    ))
    .await;
    let map = check_ways().await;
    assert_eq!(
        map[&kept],
        SignIn {
            one_step: true,
            two_steps: false,
            passkey: true,
        }
    );

    // Turning on TOTP for `kept` makes `kept` Strong (`two_steps = true, passkey = true`), so the
    // merge succeeds.
    site.run(format!(
        "INSERT INTO totp_active (person_id, credential_version, algorithm, encrypted_seed,
                                  recovery_code_hashes)
         VALUES ('{kept}', 1, 'SHA1', '{{}}', '[]');"
    ))
    .await;
    let map = check_ways().await;
    assert_eq!(
        map[&kept],
        SignIn {
            one_step: false,
            two_steps: true,
            passkey: true,
        }
    );
    site.merge(kept, gone).await.unwrap();

    // A record with only a `sign_in` external account has `one_step = true`, and a `former` one
    // does not count as a way in.
    let ext = site.person("ext").await.person_id;
    let other = site.person("other").await.person_id;
    site.run(format!(
        "UPDATE contact SET use = 'former', is_primary = false WHERE person_id = '{ext}';
         INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, use)
         VALUES (uuidv7(), '{ext}', 'google', 'https://accounts.google.com', 'only-ext', 'sign_in');"
    ))
    .await;
    let mut tx = site.store.db().identity_read().await.unwrap();
    let map = ways_in(&mut tx, [ext, other]).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        map[&ext],
        SignIn {
            one_step: true,
            two_steps: false,
            passkey: false,
        }
    );
    site.run(format!(
        "UPDATE external_identity SET use = 'former' WHERE person_id = '{ext}';"
    ))
    .await;
    let mut tx = site.store.db().identity_read().await.unwrap();
    let map = ways_in(&mut tx, [ext, other]).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(map[&ext], SignIn::default());
}

/// Every foreign key pointing at `membership` either references `(tenant_id, id)` or cascades
/// `person_id` on update, so moving a whole membership with live rows in every referencing table
/// succeeds and reverses cleanly on undo.
#[tokio::test]
async fn every_foreign_key_to_membership_lets_it_move() {
    let site = Site::start().await;
    let fks: Vec<(String, String, String, String)> = sqlx::query_as(
        r#"
        SELECT cl.relname::text AS table_name,
               c.conname::text AS constraint_name,
               string_agg(ra.attname::text, ',' ORDER BY ord.n) AS ref_columns,
               c.confupdtype::text AS on_update
        FROM pg_constraint c
        JOIN pg_class cl ON cl.oid = c.conrelid
        JOIN pg_namespace ns ON ns.oid = cl.relnamespace
        JOIN pg_class rcl ON rcl.oid = c.confrelid
        JOIN pg_namespace rns ON rns.oid = rcl.relnamespace
        CROSS JOIN LATERAL unnest(c.confkey) WITH ORDINALITY AS ord (attnum, n)
        JOIN pg_attribute ra ON ra.attrelid = rcl.oid AND ra.attnum = ord.attnum
        WHERE c.contype = 'f'
          AND ns.nspname = 'auth_reader'
          AND rns.nspname = 'auth_reader'
          AND rcl.relname = 'membership'
        GROUP BY cl.relname, c.conname, c.confupdtype
        ORDER BY cl.relname, c.conname
        "#,
    )
    .fetch_all(&site.superuser)
    .await
    .unwrap();

    // Any FK that includes `person_id` must cascade updates (`c`); any new FK fails here until
    // covered by the live move below.
    let expected: Vec<(&str, &str, &str, &str)> = vec![
        ("access_key", "key_author", "tenant_id,id", "a"),
        ("delegation", "delegation_delegator", "tenant_id,id", "a"),
        ("invitation", "invitation_author", "tenant_id,id", "a"),
        (
            "personal_permission",
            "personal_author",
            "tenant_id,id",
            "a",
        ),
        (
            "personal_permission",
            "personal_member",
            "tenant_id,id",
            "a",
        ),
        ("role_assignment", "assignment_author", "tenant_id,id", "a"),
        ("role_assignment", "assignment_member", "tenant_id,id", "a"),
        (
            "session",
            "session_membership",
            "tenant_id,id,person_id",
            "c",
        ),
    ];
    let actual: Vec<(&str, &str, &str, &str)> = fks
        .iter()
        .map(|(t, n, cols, upd)| (t.as_str(), n.as_str(), cols.as_str(), upd.as_str()))
        .collect();
    assert_eq!(actual, expected);

    // Populate every referencing table against a non-shared membership of `gone` in `there`, then
    // move that membership whole to `kept` and undo it back to `gone`.
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let there = site.organizations[1];
    let mut tx = site.store.db().identity_write().await.unwrap();
    let moved = add_member(&mut tx, gone.person_id, site.ordinary(there), Utc::now()).await;
    let moved = tx.finish(moved).await.unwrap();
    let session_id = site.open_session(&moved).await;
    let (role, agent, subject, delegation) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    site.run(format!(
        "INSERT INTO role (id, tenant_id, name, permissions)
         VALUES ('{role}', '{there}', 'Viewer', '{{cases.view}}');
         INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id, granted_by)
         VALUES (uuidv7(), '{there}', '{m}', '{role}', '{there}', '{m}');
         INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id, granted_by)
         VALUES (uuidv7(), '{there}', '{m}', 'cases.view', 'add', '{there}', '{m}');
         INSERT INTO invitation
             (id, tenant_id, place_id, email, locale, role_id, token_hash, invited_by, expires_at)
         VALUES (uuidv7(), '{there}', '{there}', 'friend@example.test', 'en', '{role}',
                 'invite-tok', '{m}', now() + '1 day');
         INSERT INTO agent (id, tenant_id, name) VALUES ('{agent}', '{there}', 'agent');
         INSERT INTO access_key (id, tenant_id, agent_id, code, digest, issued_by, created_at)
         VALUES (uuidv7(), '{there}', '{agent}', '0123456789abcdef',
                 decode(repeat('00', 32), 'hex'), '{m}', now());
         INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key, last_generation)
         VALUES ('{subject}', '{there}', '{there}', 'case', '{subject}', 1);
         INSERT INTO delegation (id, tenant_id, subject_id, generation, delegator_membership_id,
                                 agent_id, permissions, issued_at, expires_at)
         VALUES ('{delegation}', '{there}', '{subject}', 1, '{m}', '{agent}', '{{cases.view}}',
                 now(), now() + '1 day');
         UPDATE delegation_subject
         SET active_delegation_id = '{delegation}', active_membership_id = '{m}',
             active_agent_id = '{agent}'
         WHERE id = '{subject}';",
        m = moved.membership_id,
    ))
    .await;

    let merged = site.merge(kept.person_id, gone.person_id).await.unwrap();
    let session_person: Uuid =
        sqlx::query_scalar("SELECT person_id FROM auth_reader.session WHERE id = $1")
            .bind(session_id)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    assert_eq!(session_person, kept.person_id);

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
    let session_person: Uuid =
        sqlx::query_scalar("SELECT person_id FROM auth_reader.session WHERE id = $1")
            .bind(session_id)
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    assert_eq!(session_person, gone.person_id);
}
