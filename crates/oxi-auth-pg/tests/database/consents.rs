//! Consents on the real tables: rights, simultaneous requests, and what an erasure leaves.

use chrono::{Duration, Utc};
use oxi_auth_core::consent::{
    Code, Demand, DocumentKey, Language, NewVersion, PendingSecret, Published, Refusal, Text,
    TextDigest, TextLink, VersionLabel, Weight, WhoseWord, Why, Withdrawal, WithdrawalRule,
};
use oxi_auth_core::merge::{AllowMerges, DynMergePolicy};
use oxi_auth_core::ports::{
    AcceptanceSpec, Actor, ConsentStore, MergeAgreement, MergeAsker, MergeOrder, MergeStore,
    Representation, SpokenBy, WithdrawalSpec,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::{AuthError, SystemClock};
use uuid::Uuid;

use super::support::*;
use crate::store::claim_early_consents;
use crate::{PgAuthStore, TABLES};

const CLOCK: SystemClock = SystemClock;

fn code_word(text: &str) -> Code {
    Code::new(text).unwrap()
}

fn policy() -> DocumentKey {
    DocumentKey {
        organization: None,
        code: code_word("privacy_policy"),
    }
}

fn text(language: &str) -> Text {
    Text {
        language: Language::new(language).unwrap(),
        digest: TextDigest::of(language.as_bytes()),
        link: TextLink::new(format!("https://example.org/{language}")).unwrap(),
    }
}

fn version(label: &str) -> NewVersion {
    NewVersion {
        label: VersionLabel::new(label).unwrap(),
        // Finer than the database keeps: the same version again is still the same.
        in_force_from: chrono::DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap(),
        accept_again: true,
        lasts_days: Some(365),
        texts: vec![text("kk"), text("ru")],
    }
}

fn yes(version: i64) -> AcceptanceSpec {
    AcceptanceSpec {
        document: policy(),
        request: Uuid::new_v4(),
        version,
        language: Language::new("kk").unwrap(),
        method: code_word("checkbox_web"),
    }
}

fn no() -> WithdrawalSpec {
    WithdrawalSpec {
        document: policy(),
        request: Uuid::new_v4(),
        method: code_word("button_app"),
    }
}

/// A database with one published document and two people.
async fn prepared() -> (Database, PgAuthStore, [Uuid; 2]) {
    let database = Database::with(&Target::reader()).await;
    let store = database.connect(&Target::reader()).await.unwrap();
    let organization = tenant(&store).await;
    let mut people = [Uuid::nil(); 2];
    for (number, id) in people.iter_mut().enumerate() {
        let name = format!("reader-{number}");
        *id = member(&store, organization, &name).await.person_id;
    }
    store
        .publish_document(policy(), version("1"))
        .await
        .unwrap();
    (database, store, people)
}

async fn why(store: &PgAuthStore, person: Uuid, whose: WhoseWord) -> Option<Why> {
    let documents = store.documents(vec![policy()]).await.unwrap();
    let demands = [Demand {
        document: policy(),
        weight: Weight::Mandatory,
        whose,
    }];
    let consents = store.consents_of(person).await.unwrap();
    let due = consents.due(&demands, &documents, Utc::now()).unwrap();
    due.mandatory.first().map(|ask| ask.why)
}

#[tokio::test]
async fn a_document_is_published_once_and_read_back_whole() {
    let (_database, store, _) = prepared().await;
    let again = store
        .publish_document(policy(), version("1"))
        .await
        .unwrap();
    assert!(matches!(again, Published::Repeated(_)));
    let mut changed = version("1");
    changed.lasts_days = None;
    let refused = store.publish_document(policy(), changed).await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "{refused:?}"
    );

    let label = VersionLabel::new("1").unwrap();
    for _ in 0..2 {
        store
            .add_document_text(policy(), label.clone(), text("en"))
            .await
            .unwrap();
    }
    let second = store
        .publish_document(policy(), version("2"))
        .await
        .unwrap();
    let Published::New(second) = second else {
        panic!("a new version");
    };
    let documents = store.documents(vec![policy()]).await.unwrap();
    let versions = documents[0].versions();
    assert_eq!((versions.len(), &versions[1]), (2, &second));
    assert_eq!(versions[0].texts.len(), 3);

    // The same code in an organization is another document.
    let of_organization = DocumentKey {
        organization: Some(tenant(&store).await),
        ..policy()
    };
    assert!(
        store
            .documents(vec![of_organization.clone()])
            .await
            .unwrap()
            .is_empty()
    );
    store
        .publish_document(of_organization.clone(), version("1"))
        .await
        .unwrap();
    let both = store
        .documents(vec![policy(), of_organization])
        .await
        .unwrap();
    assert_eq!([both[0].versions().len(), both[1].versions().len()], [2, 1]);
}

#[tokio::test]
async fn what_a_person_said_is_kept_and_an_erasure_takes_only_the_person() {
    let (database, store, [reader, parent]) = prepared().await;
    let first = yes(1);
    let given = store
        .accept(reader, first.clone(), SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    assert_eq!(why(&store, reader, WhoseWord::Person).await, None);
    let answer = store
        .withdraw(
            reader,
            no(),
            SpokenBy::Person,
            WithdrawalRule::Mandatory,
            &CLOCK,
        )
        .await
        .unwrap();
    assert!(matches!(answer, Withdrawal::Mandatory(_)));
    // The first request once more, late.
    let retry = store
        .accept(reader, first, SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    assert!(retry.repeated && retry.entries[0].request == given.entries[0].request);
    assert_eq!(
        why(&store, reader, WhoseWord::Person).await,
        Some(Why::Withdrawn)
    );

    let by = SpokenBy::Representative {
        person: parent,
        representation: Representation {
            basis: code_word("parent"),
            until: Utc::now() + Duration::days(30),
        },
    };
    store.accept(reader, yes(1), by, &CLOCK).await.unwrap();
    assert_eq!(why(&store, reader, WhoseWord::Representative).await, None);
    assert_eq!(
        store.consents_of(reader).await.unwrap().entries().count(),
        3
    );

    assert_eq!(
        store.unlink_consents(vec![reader, parent]).await.unwrap(),
        2
    );
    assert_eq!(
        store.consents_of(reader).await.unwrap().entries().count(),
        0
    );
    let superuser = database.superuser().await;
    let mut left = String::new();
    for table in TABLES
        .iter()
        .filter(|table| table.name.starts_with("consent_"))
    {
        let rows: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT string_agg(t::text, ' ') FROM auth_reader.{} t",
            table.name
        )))
        .fetch_one(&superuser)
        .await
        .unwrap();
        left += &rows.unwrap_or_default();
    }
    assert!(left.contains("checkbox_web") && left.contains("parent"));
    for person in [reader, parent] {
        assert!(!left.contains(&person.to_string()));
    }
}

#[tokio::test]
async fn simultaneous_answers_of_one_person_get_their_own_numbers() {
    let (_database, store, [reader, _]) = prepared().await;
    let accept = || store.accept(reader, yes(1), SpokenBy::Person, &CLOCK);
    let same = yes(1);
    let repeat = || store.accept(reader, same.clone(), SpokenBy::Person, &CLOCK);
    let (a, b, c, d) = tokio::join!(accept(), accept(), repeat(), repeat());
    for answer in [&a, &b] {
        assert!(!answer.as_ref().unwrap().repeated);
    }
    let [c, d] = [c.unwrap(), d.unwrap()];
    assert_eq!(c.entries, d.entries);
    assert_ne!(c.repeated, d.repeated);
    let consents = store.consents_of(reader).await.unwrap();
    let mut numbers: Vec<i64> = consents.entries().map(|entry| entry.number).collect();
    numbers.sort_unstable();
    assert_eq!(numbers, [1, 2, 3]);
}

#[tokio::test]
async fn early_consents_go_to_one_person_and_disappear_in_time() {
    let (database, store, [reader, other]) = prepared().await;
    let secret = PendingSecret::generate();
    let day = Duration::days(1);
    let early = yes(1);
    for _ in 0..2 {
        store
            .accept_early(&secret, early.clone(), day, &CLOCK)
            .await
            .unwrap();
    }
    let tenant = Uuid::now_v7();
    let stranger = PendingSecret::generate();
    let nothing = store.claim_early(reader, tenant, &stranger, &CLOCK).await;
    let refused = |answer: &Result<usize, AuthError>| {
        matches!(
            answer,
            Err(AuthError::ConsentRefused(Refusal::NothingPending))
        )
    };
    assert!(refused(&nothing), "{nothing:?}");

    // Two people come with one secret at once: the second one waits for the first.
    let mut first = store.db().identity_write().await.unwrap();
    let claimed = claim_early_consents(&mut first, reader, tenant, &secret, &CLOCK).await;
    assert_eq!(claimed.unwrap(), 1);
    let (second, ()) = tokio::join!(store.claim_early(other, tenant, &secret, &CLOCK), async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        first.commit().await.unwrap();
    });
    assert!(refused(&second), "{second:?}");
    let left = store.consents_of(other).await.unwrap();
    assert_eq!(left.entries().count(), 0);

    // An expired registration is swept by the next one, whoever it is.
    let superuser = database.superuser().await;
    let expired = PendingSecret::generate();
    store
        .accept_early(&expired, yes(1), day, &CLOCK)
        .await
        .unwrap();
    run(
        &superuser,
        "UPDATE auth_reader.consent_pending SET expires_at = now() - interval '1 second'",
    )
    .await;
    let late = store.claim_early(reader, tenant, &expired, &CLOCK).await;
    assert!(refused(&late), "{late:?}");
    store
        .accept_early(&stranger, yes(1), day, &CLOCK)
        .await
        .unwrap();
    let keys: Vec<String> = sqlx::query_scalar("SELECT key FROM auth_reader.consent_pending")
        .fetch_all(&superuser)
        .await
        .unwrap();
    assert_eq!(keys, [stranger.key().as_str()]);
    assert!(!keys[0].contains(stranger.expose()));
}

#[tokio::test]
async fn organizations_see_no_consent_table_and_nobody_changes_a_proof() {
    let (database, store, [reader, _]) = prepared().await;
    store
        .accept(reader, yes(1), SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    let pool = database.pool(READER_APP, 1).await;
    let organization = tenant(&store).await;
    run(
        &pool,
        format!(
            "SET ROLE auth_reader_tenant; SET search_path = auth_reader;
             SET app.tenant_id = '{organization}'"
        ),
    )
    .await;
    let tables = TABLES
        .iter()
        .filter(|table| table.name.starts_with("consent_"));
    for table in tables {
        for sql in [
            format!("SELECT count(*) FROM {}", table.name),
            format!("INSERT INTO {} DEFAULT VALUES", table.name),
        ] {
            let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&pool)
                .await;
            assert_eq!(code(result), "42501", "{sql}");
        }
    }

    let superuser = database.superuser().await;
    for table in ["consent_version", "consent_text", "consent_entry"] {
        for sql in [
            format!("UPDATE auth_reader.{table} SET document_id = document_id"),
            format!("DELETE FROM auth_reader.{table}"),
        ] {
            let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&superuser)
                .await;
            assert_eq!(code(result), "P0001", "{sql}");
        }
    }
    // A consent to a text that was never published does not fit into the table.
    let forged = "INSERT INTO auth_reader.consent_entry
        (dossier_id, number, request_id, document_id, said_at, method, version, language, digest)
        SELECT dossier_id, 2, gen_random_uuid(), document_id, now(), method, version, language,
               sha256('another text') FROM auth_reader.consent_entry";
    assert_eq!(
        code(sqlx::raw_sql(forged).execute(&superuser).await),
        "23503"
    );
}

#[tokio::test]
async fn nobody_speaks_for_a_person_who_is_not_there() {
    let (_database, store, [reader, _]) = prepared().await;
    let answer = store
        .accept(Uuid::now_v7(), yes(1), SpokenBy::Person, &CLOCK)
        .await;
    assert!(matches!(answer, Err(AuthError::NotFound(_))), "{answer:?}");
    let mut unknown = yes(1);
    unknown.document.code = code_word("never_published");
    let answer = store
        .accept(reader, unknown, SpokenBy::Person, &CLOCK)
        .await;
    assert!(matches!(answer, Err(AuthError::NotFound(_))), "{answer:?}");
}

/// Two records turn out to be one person. Consents of both count, and what the person takes back
/// afterwards does not come alive when the merge is undone.
#[tokio::test]
async fn consents_of_a_merged_record_count_and_stay_where_they_were() {
    let (database, store, [reader, former]) = prepared().await;
    store
        .accept(former, yes(1), SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    assert!(why(&store, reader, WhoseWord::Person).await.is_some());
    let superuser = database.superuser().await;
    let set = async |state: &str| {
        let sql = format!("UPDATE auth_reader.person SET {state} WHERE id = '{former}'");
        run(&superuser, sql).await;
    };
    set(&format!("status = 'merged', merged_into = '{reader}'")).await;
    assert_eq!(why(&store, reader, WhoseWord::Person).await, None);
    let late = store.accept(former, yes(1), SpokenBy::Person, &CLOCK).await;
    assert!(matches!(late, Err(AuthError::NotFound(_))), "{late:?}");

    // Taken back in every record where the consent stands: first in one, then in both.
    for rows_written in [1, 2] {
        let rule = WithdrawalRule::Mandatory;
        let answer = store
            .withdraw(reader, no(), SpokenBy::Person, rule, &CLOCK)
            .await
            .unwrap();
        assert!(
            matches!(&answer, Withdrawal::Mandatory(rows) if rows.entries.len() == rows_written),
            "{answer:?}"
        );
        assert_eq!(
            why(&store, reader, WhoseWord::Person).await,
            Some(Why::Withdrawn)
        );
        set("status = 'active', merged_into = NULL").await;
        assert_eq!(
            why(&store, former, WhoseWord::Person).await,
            Some(Why::Withdrawn)
        );
        for person in [reader, former] {
            store
                .accept(person, yes(1), SpokenBy::Person, &CLOCK)
                .await
                .unwrap();
        }
        set(&format!("status = 'merged', merged_into = '{reader}'")).await;
    }
}

/// In a chain `B <- C` followed by `A <- B`, consents accepted on `C` still count for `A`,
/// `withdraw(A)` withdraws them on `C`, and `accept(A)` works afterwards.
#[tokio::test]
async fn consents_survive_a_chain_of_three_merged_records() {
    let database = Database::with(&Target::reader()).await;
    let store = database.connect(&Target::reader()).await.unwrap();
    let organization = tenant(&store).await;
    let owner = member(&store, organization, "chain-owner").await.person_id;
    let a = member(&store, organization, "chain-a").await.person_id;
    let b = member(&store, organization, "chain-b").await.person_id;
    let c = member(&store, organization, "chain-c").await.person_id;
    store
        .publish_document(policy(), version("1"))
        .await
        .unwrap();

    // `c` accepts v1 before either merge happens.
    store
        .accept(c, yes(1), SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    assert!(why(&store, a, WhoseWord::Person).await.is_some());

    let rule = DynMergePolicy::new_box(AllowMerges);
    let admin = MergeAsker::Administrator {
        actor: Actor {
            person_id: owner,
            confirmation: Confirmation::Fresh,
            session: None,
        },
        second_factor: true,
    };
    let join_pair = async |kept: Uuid, gone: Uuid| {
        let order = MergeOrder {
            kept,
            gone,
            by: admin.clone(),
        };
        let plan = store.plan_merge(order.clone(), &rule).await.unwrap();
        let agreement = MergeAgreement {
            shown: plan.draft().fingerprint().clone(),
            consents: vec![],
            undo_for: Duration::days(30),
        };
        store.merge(order, agreement, &rule).await.unwrap()
    };

    // First `b <- c`, then `a <- b`: `c` is two hops below `a`.
    let _first = join_pair(b, c).await;
    let second = join_pair(a, b).await;

    // `a` sees `c`'s consent through the two-hop chain.
    assert_eq!(why(&store, a, WhoseWord::Person).await, None);
    let entries = store.consents_of(a).await.unwrap();
    assert_eq!(entries.entries().count(), 1);

    // `withdraw(a)` withdraws `c`'s consent; `a` now needs to accept again.
    let withdrawn = store
        .withdraw(a, no(), SpokenBy::Person, WithdrawalRule::Mandatory, &CLOCK)
        .await
        .unwrap();
    assert!(
        matches!(&withdrawn, Withdrawal::Mandatory(rows) if rows.entries.len() == 1),
        "{withdrawn:?}"
    );
    assert_eq!(
        why(&store, a, WhoseWord::Person).await,
        Some(Why::Withdrawn)
    );

    // Accepting anew on `a` satisfies the demand again, while undoing `a <- b` leaves `b`
    // seeing `c`'s withdrawn consent.
    store
        .accept(a, yes(1), SpokenBy::Person, &CLOCK)
        .await
        .unwrap();
    assert_eq!(why(&store, a, WhoseWord::Person).await, None);

    let undo = store
        .plan_separation(second.record.id, admin.clone())
        .await
        .unwrap();
    store
        .separate(second.record.id, admin, undo.fingerprint().clone())
        .await
        .unwrap();
    assert_eq!(
        why(&store, b, WhoseWord::Person).await,
        Some(Why::Withdrawn)
    );
}
