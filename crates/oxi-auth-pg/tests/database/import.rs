//! People from an older system, on a real database. Which value wins is tested in the core.

mod rollback_sql;

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, SubsecRound, TimeZone, Utc};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::consent::{
    Code, DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::erasure::Stage;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::import::{
    ImportAnswer, ImportKey, ImportRefusal, ImportResult, ImportedConsent, ImportedContact,
    ImportedMembership, ImportedName, ImportedPassword, ImportedPerson, ImportedRole,
    ImportedState, MembershipTerms, OWNER, Part, Rehearsal, RoleAt, RollbackOptions,
    RollbackSkipReason, SignInOutlook, Standing,
};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::people::{EntranceUse, NewContact, NewPerson};
use oxi_auth_core::ports::{
    Actor, ConsentStore, ContactStore, CredentialStore, ErasureAsk, ErasureStore, FactorStore,
    ImportStore, MembershipStore, PeopleStore, RoleActor, RoleStore, SessionStore,
};
use oxi_auth_core::recovery::RemovalProof;
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::rights::{Confirmation, MembershipStatus, PersonStatus};
use oxi_auth_core::secret::SealingKeyRing;
use oxi_auth_core::session::NewSession;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult, OsEntropy, SecretString};
use sqlx::PgPool;
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, Target, email, member, role, role_names, run, tenant};
use crate::PgAuthStore;
use crate::store::{LOCK_PEOPLE_SQL, finish_leaving_entrances, give_roles_for_test, import_people};

pub const HASHES: [&str; 2] = [
    "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=65536,t=3,p=4$AgAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
];

struct World {
    store: PgAuthStore,
    organization: Uuid,
    mechanic: Uuid,
    database: Database,
}

fn day(number: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2021, 3, number, 9, 0, 0).unwrap()
}

fn key() -> ImportKey {
    ImportKey::new(&SecretString::new("salt of the server")).unwrap()
}

fn contact(name: &str, standing: Standing) -> ImportedContact {
    ImportedContact {
        contact: email(name),
        standing,
    }
}

fn proved(name: &str) -> ImportedContact {
    contact(name, Standing::Proved { at: day(1) })
}

fn result(answer: &ImportAnswer) -> Option<ImportResult> {
    match answer {
        ImportAnswer::Done { result, .. } => Some(*result),
        ImportAnswer::Refused(_) => None,
    }
}

fn kept(answer: &ImportAnswer) -> BTreeSet<Part> {
    match answer {
        ImportAnswer::Done { kept, .. } => kept.clone(),
        ImportAnswer::Refused(refusal) => panic!("{refusal:?}"),
    }
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let organization = tenant(&store).await;
        let mechanic = role(&store, organization, "Mechanic").await;
        Self {
            store,
            organization,
            mechanic,
            database,
        }
    }

    fn record(&self, name: &str) -> ImportedPerson {
        ImportedPerson {
            id: Uuid::now_v7(),
            state: ImportedState::Active,
            display_name: Some(ImportedName(name.to_owned())),
            locale: Some("en".to_owned()),
            created_at: day(1),
            contacts: vec![proved(name)],
            password: ImportedPassword::from_hash(HASHES[0]),
            password_version: Some(5),
            memberships: vec![ImportedMembership {
                tenant_id: self.organization,
                suspended: false,
                requires_second_factor: false,
                roles: vec![ImportedRole {
                    role: self.mechanic.to_string(),
                    place: self.organization,
                }],
            }],
            consents: Vec::new(),
            left_out: Vec::new(),
        }
    }

    async fn import(&self, records: &[ImportedPerson]) -> Vec<ImportAnswer> {
        let imported = self.store.import_people(&key(), records, Utc::now()).await;
        imported.unwrap()
    }

    async fn one(&self, record: &ImportedPerson) -> ImportAnswer {
        self.import(std::slice::from_ref(record)).await.remove(0)
    }

    async fn superuser(&self) -> PgPool {
        self.database.superuser().await
    }

    /// Everything the module has stored, to see that nothing changed.
    async fn contents(&self) -> Vec<String> {
        let superuser = self.superuser().await;
        let mut contents = Vec::new();
        for table in [
            "person",
            "contact",
            "password_credential",
            "membership",
            "role_assignment",
            "imported_person",
            "consent_entry",
            "audit_log",
        ] {
            let sql = format!("SELECT t::text FROM auth_reader.{table} t ORDER BY 1");
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_all(&superuser)
                .await
                .unwrap();
            contents.extend(rows);
        }
        contents
    }
}

#[tokio::test]
async fn a_person_comes_with_everything_and_a_repeat_changes_nothing() {
    let world = World::start().await;
    let dana = world.record("dana");
    let answer = world.one(&dana).await;
    let ImportAnswer::Done {
        result, outlook, ..
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert_eq!(result, ImportResult::Created);
    assert_eq!(outlook, SignInOutlook::Password);

    let person = world.store.find_person(dana.id).await.unwrap().unwrap();
    assert_eq!(person.created_at, day(1));
    assert_eq!(person.display_name.as_deref(), Some("dana"));
    assert!(person.name_confirmed_at.is_some());
    let found = world
        .store
        .find_for_password(world.organization, &email("DANA"))
        .await
        .unwrap()
        .unwrap();
    let password = found.password.unwrap();
    assert_eq!(password.version, 5);
    assert_eq!(
        password.hash.expose_secret(),
        format!("imported:{}", HASHES[0])
    );
    assert_eq!(role_names(&world.store, &found.member).await, ["Mechanic"]);

    let before = world.contents().await;
    for _ in 0..2 {
        let again = world.one(&dana).await;
        assert_eq!(super::import::result(&again), Some(ImportResult::Unchanged));
        assert!(kept(&again).is_empty());
    }
    assert_eq!(world.contents().await, before);
}

#[tokio::test]
async fn a_later_portion_changes_only_what_nobody_changed_here() {
    let world = World::start().await;
    let [mut dana, mut erik] = [world.record("dana"), world.record("erik")];
    world.import(&[dana.clone(), erik.clone()]).await;
    let now = Utc::now();
    // Dana signs in here, and the hash is replaced. Erik chooses another password and address.
    let own = || SecretString::new("$argon2id$own");
    let store = &world.store;
    store
        .upgrade_password_hash(dana.id, 5, own())
        .await
        .unwrap();
    store
        .set_password(erik.id, own(), false, &Occasion::at(now))
        .await
        .unwrap();
    let new = store
        .add_contact(erik.id, &email("new"), now)
        .await
        .unwrap();
    store
        .confirm_contact(erik.id, new.id, &Occasion::at(now))
        .await
        .unwrap();
    let old = store
        .find_by_contact(&email("erik"))
        .await
        .unwrap()
        .unwrap();
    store
        .remove_contact(erik.id, old.id, RemovalProof::default(), &Occasion::at(now))
        .await
        .unwrap();
    finish_leaving_entrances(store.db(), now + Duration::days(8))
        .await
        .unwrap();

    for record in [&mut dana, &mut erik] {
        record.password = ImportedPassword::from_hash(HASHES[1]);
        record.password_version = Some(6);
        record.memberships[0].requires_second_factor = true;
        record.memberships[0].roles.clear();
    }
    let answers = world.import(&[dana.clone(), erik.clone()]).await;
    assert!(kept(&answers[0]).is_empty());
    assert_eq!(kept(&answers[1]), [Part::Contacts, Part::Password].into());

    let find = async |name: &str| {
        let address = email(name);
        let found = store.find_for_password(world.organization, &address);
        found.await.unwrap()
    };
    let dana_now = find("dana").await.unwrap();
    assert!(dana_now.member.requires_second_factor);
    assert!(role_names(store, &dana_now.member).await.is_empty());
    let hash = dana_now.password.unwrap();
    assert_eq!(hash.hash.expose_secret(), format!("imported:{}", HASHES[1]));
    assert!(find("erik").await.is_none());
    let erik_now = find("new").await.unwrap();
    assert_eq!(
        erik_now.password.unwrap().hash.expose_secret(),
        "$argon2id$own"
    );
    assert!(erik_now.member.requires_second_factor);
}

#[tokio::test]
async fn a_transaction_of_the_project_takes_the_person_back() {
    let target = Target::reader();
    let world = World::start().await;
    let pool = world.database.pool(PROJECT_APP, 2).await;
    let shared = world.database.connect_shared(&target, &pool).await;
    let dana = world.record("dana");
    let bring = async |keep: bool| {
        let mut project = pool.begin().await.unwrap();
        let records = [dana.clone()];
        let answers = shared
            .db()
            .in_identity(&mut project, async |tx| {
                import_people(tx, &key(), &records, Utc::now()).await
            })
            .await
            .unwrap();
        if keep {
            project.commit().await.unwrap();
        } else {
            project.rollback().await.unwrap();
        }
        result(&answers[0])
    };
    assert_eq!(bring(false).await, Some(ImportResult::Created));
    assert!(world.store.find_person(dana.id).await.unwrap().is_none());
    assert_eq!(bring(true).await, Some(ImportResult::Created));
    assert_eq!(bring(true).await, Some(ImportResult::Unchanged));
}

#[tokio::test]
async fn one_record_the_database_refuses_leaves_the_others_alone() {
    let world = World::start().await;
    let mut broken = world.record("broken");
    broken.display_name = Some(ImportedName("zero \0 byte".to_owned()));
    let stranger = member(&world.store, world.organization, "here").await;
    let mut taken = world.record("other");
    taken.id = stranger.person_id;
    let records = [
        world.record("one"),
        broken,
        world.record("here"),
        taken,
        world.record("two"),
    ];
    let answers = world.import(&records).await;
    let refused = |refusal| ImportAnswer::Refused(refusal);
    assert_eq!(result(&answers[0]), Some(ImportResult::Created));
    assert_eq!(answers[1], refused(ImportRefusal::NotStored));
    let person = stranger.person_id;
    assert_eq!(answers[2], refused(ImportRefusal::AddressTaken { person }));
    assert_eq!(answers[3], refused(ImportRefusal::NumberTaken));
    assert_eq!(result(&answers[4]), Some(ImportResult::Created));
}

#[tokio::test]
async fn all_states_and_standings_fit_into_the_tables() {
    let world = World::start().await;
    let mut kept_one = world.record("kept");
    let former = Standing::Former { proved_at: day(2) };
    kept_one.contacts.push(contact("old", former));
    let mut merged = world.record("ignored");
    merged.state = ImportedState::Merged { into: kept_one.id };
    let mut erased = world.record("gone");
    erased.state = ImportedState::Erased;
    let mut blocked = world.record("blocked");
    blocked.state = ImportedState::Blocked;
    blocked.contacts = vec![contact("typed", Standing::Typed)];
    // The merged one stands before the one it leads to and is told so.
    let records = [
        kept_one.clone(),
        merged.clone(),
        erased.clone(),
        blocked.clone(),
    ];
    let rehearsed = world
        .store
        .rehearse_import(&key(), &records, &mut Rehearsal::default(), Utc::now())
        .await
        .unwrap();
    let answers = world.import(&records).await;
    assert_eq!(answers, rehearsed);
    assert!(
        answers
            .iter()
            .all(|a| result(a) == Some(ImportResult::Created))
    );

    let person = async |id| world.store.find_person(id).await.unwrap().unwrap();
    let merged_now = person(merged.id).await;
    assert_eq!(merged_now.status, PersonStatus::Merged);
    assert_eq!(merged_now.merged_into, Some(kept_one.id));
    assert_eq!(merged_now.display_name, None);
    assert_eq!(person(erased.id).await.status, PersonStatus::Erased);
    assert_eq!(person(blocked.id).await.status, PersonStatus::Blocked);
    let old = world.store.find_by_contact(&email("old")).await.unwrap();
    assert_eq!(old.unwrap().used_for, EntranceUse::Former);
    let typed = world.store.contacts_of(blocked.id).await.unwrap();
    assert_eq!(typed[0].used_for, EntranceUse::AwaitsProof);

    let before = world.contents().await;
    let again = world.import(&records).await;
    assert!(
        again
            .iter()
            .all(|a| result(a) == Some(ImportResult::Unchanged))
    );
    assert_eq!(world.contents().await, before);

    // The older system merges somebody who is here already, into a person who comes just now.
    let newcomer = world.record("newcomer");
    blocked.state = ImportedState::Merged { into: newcomer.id };
    let answers = world.import(&[newcomer, blocked.clone()]).await;
    assert_eq!(result(&answers[1]), Some(ImportResult::Updated));
    assert!(
        world
            .store
            .contacts_of(blocked.id)
            .await
            .unwrap()
            .is_empty()
    );
    let membership = world.store.memberships_of(blocked.id).await.unwrap();
    assert_eq!(membership[0].status, MembershipStatus::Ended);
}

/// The person proves the address here, and it stops waiting.
#[tokio::test]
async fn a_waiting_address_can_be_proved_and_removed() {
    let world = World::start().await;
    let mut dana = world.record("dana");
    dana.contacts = vec![
        contact("one", Standing::Typed),
        contact("two", Standing::Typed),
    ];
    world.one(&dana).await;
    let (store, now) = (&world.store, Utc::now());
    let address = email("one");
    let found = store
        .find_for_password(world.organization, &address)
        .await
        .unwrap()
        .expect("waiting address is found for password+proof flow");
    assert!(found.awaiting_contact.is_some());
    assert!(
        store
            .find_waiting_contact(&address)
            .await
            .unwrap()
            .is_some()
    );
    let one = store
        .add_contact(dana.id, &email("one"), now)
        .await
        .unwrap();
    assert_eq!(one.used_for, EntranceUse::AwaitsProof);
    assert_eq!(found.awaiting_contact, Some(one.id));
    let one = store
        .confirm_contact(dana.id, one.id, &Occasion::at(now))
        .await
        .unwrap();
    assert!(one.is_primary && one.used_for == EntranceUse::SignIn);
    let proved_found = store
        .find_for_password(world.organization, &address)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(proved_found.awaiting_contact, None);
    assert!(
        store
            .find_waiting_contact(&address)
            .await
            .unwrap()
            .is_none()
    );
    let two = store
        .add_contact(dana.id, &email("two"), now)
        .await
        .unwrap();
    store
        .remove_contact(dana.id, two.id, RemovalProof::default(), &Occasion::at(now))
        .await
        .unwrap();
    let answer = world.one(&dana).await;
    assert_eq!(kept(&answer), [Part::Contacts].into());
}

#[tokio::test]
async fn the_last_owner_stays_and_rights_change_in_the_queue() {
    let world = World::start().await;
    let mut boss = world.record("boss");
    boss.memberships[0].roles[0].role = OWNER.to_owned();
    world.one(&boss).await;
    let store = &world.store;
    let owner = store
        .find_member(world.organization, boss.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(role_names(store, &owner).await, ["Owner"]);
    let mut sent_away = boss.clone();
    sent_away.memberships.clear();
    let organization = world.organization;
    assert_eq!(
        world.one(&sent_away).await,
        ImportAnswer::Refused(ImportRefusal::LastOwner { organization })
    );
    member(store, organization, "another").await;
    let answer = world.one(&sent_away).await;
    assert_eq!(result(&answer), Some(ImportResult::Updated));

    // Somebody holds the queue. A portion that changes no rights does not stand in it.
    let mut dana = world.record("dana");
    world.one(&dana).await;
    let mut held = store.db().tenant_write(organization).await.unwrap();
    held.change_rights().await.unwrap();
    dana.display_name = Some(ImportedName("Dana R.".to_owned()));
    let answers = world.import(&[dana.clone(), world.record("new")]).await;
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    dana.memberships[0].suspended = true;
    let waiting = world.one(&dana);
    let free = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        held.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(waiting, free);
    assert_eq!(result(&answer), Some(ImportResult::Updated));
}

#[tokio::test]
async fn a_rehearsal_says_the_same_and_writes_nothing() {
    let world = World::start().await;
    let first = world.record("shared");
    let mut second = world.record("SHARED");
    let mut third = world.record("third");
    third.contacts.push(contact("shared", Standing::Typed));
    let here = world.record("here");
    world.one(&here).await;
    let mut moved = here.clone();
    moved.contacts = vec![proved("moved")];
    second.memberships.clear();
    // The address becomes free in one portion and is taken in the next one.
    let portions = [
        vec![first, moved, third],
        vec![second, world.record("here")],
    ];
    let before = world.contents().await;
    let (key, mut rehearsal) = (key(), Rehearsal::default());
    let mut said = Vec::new();
    for portion in &portions {
        let rehearsed = world
            .store
            .rehearse_import(&key, portion, &mut rehearsal, Utc::now());
        said.extend(rehearsed.await.unwrap());
    }
    assert_eq!(world.contents().await, before);
    let mut done = Vec::new();
    for portion in &portions {
        done.extend(world.import(portion).await);
    }
    assert_eq!(said, done);
    let refused = done.iter().filter(|answer| result(answer).is_none());
    assert_eq!(refused.count(), 1, "{done:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_commands_and_people_who_sign_up_meanwhile_do_not_disturb_each_other() {
    let world = World::start().await;
    let records: Vec<ImportedPerson> = (0..200)
        .map(|number| world.record(&format!("p{number}")))
        .collect();
    let backwards: Vec<ImportedPerson> = records.iter().rev().cloned().collect();
    let command = async |records: &[ImportedPerson]| {
        let mut created = 0;
        for portion in records.chunks(20) {
            let answers = world.import(portion).await;
            let new = |answer: &&ImportAnswer| result(answer) == Some(ImportResult::Created);
            created += answers.iter().filter(new).count();
        }
        created
    };
    let sign_up = async {
        let mut faster = 0;
        for number in (5..200).step_by(10) {
            let person = NewPerson {
                contacts: vec![NewContact::imported(
                    email(&format!("p{number}")),
                    Utc::now(),
                )],
                ..NewPerson::default()
            };
            let created: AuthResult<_> = world.store.create_person(person, Utc::now()).await;
            faster += usize::from(created.is_ok());
        }
        faster
    };
    let (one, two, faster) = tokio::join!(command(&records), command(&backwards), sign_up);
    assert_eq!(one + two + faster, 200, "{one} {two} {faster}");
    let people: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.person")
        .fetch_one(&world.superuser().await)
        .await
        .unwrap();
    assert_eq!(people, 200);
}

#[tokio::test]
async fn consents_keep_their_moment_and_a_withdrawal_from_here() {
    let world = World::start().await;
    let document = DocumentKey {
        organization: Some(world.organization),
        code: Code::new("privacy_policy").unwrap(),
    };
    let version = NewVersion {
        label: VersionLabel::new("2021-01").unwrap(),
        in_force_from: day(1),
        accept_again: true,
        lasts_days: None,
        texts: vec![Text {
            language: Language::new("kk").unwrap(),
            digest: TextDigest::of(b"text"),
            link: TextLink::new("https://example.org/privacy").unwrap(),
        }],
    };
    let store = &world.store;
    store
        .publish_document(document.clone(), version)
        .await
        .unwrap();
    let mut dana = world.record("dana");
    dana.consents = vec![ImportedConsent {
        document: document.clone(),
        version: VersionLabel::new("2021-01").unwrap(),
        language: Language::new("kk").unwrap(),
        method: Code::new("checkbox_app").unwrap(),
        accepted_at: day(3),
        withdrawn_at: None,
    }];
    world.one(&dana).await;
    let said = async || {
        let consents = store.consents_of(dana.id).await.unwrap();
        let entries = consents.entries();
        entries
            .map(|entry| (entry.at, entry.is_withdrawal()))
            .collect::<Vec<_>>()
    };
    assert_eq!(said().await, [(day(3), false)]);
    world.one(&dana).await;
    dana.consents[0].withdrawn_at = Some(day(4));
    world.one(&dana).await;
    assert_eq!(said().await, [(day(3), false), (day(4), true)]);
}

#[tokio::test]
async fn the_end_of_the_move_forgets_what_was_written() {
    let world = World::start().await;
    let [dana, erik] = [world.record("dana"), world.record("erik")];
    world.import(&[dana.clone(), erik.clone()]).await;
    let own = SecretString::new("$argon2id$own");
    let store = &world.store;
    store.upgrade_password_hash(dana.id, 5, own).await.unwrap();
    let finished = store.finish_import().await.unwrap();
    assert_eq!((finished.forgotten, finished.imported_passwords), (2, 1));
    let again = store.finish_import().await.unwrap();
    assert_eq!((again.forgotten, again.imported_passwords), (0, 1));
    assert_eq!(
        world.one(&dana).await,
        ImportAnswer::Refused(ImportRefusal::NumberTaken)
    );
    run(
        &world.superuser().await,
        format!(
            "DELETE FROM auth_reader.password_credential WHERE person_id = '{}'",
            erik.id
        ),
    )
    .await;
    assert_eq!(store.finish_import().await.unwrap().imported_passwords, 0);
}

/// when a typed or former address moves from A to B and B precedes A in the portion,
/// B must still receive the address instead of dropping it with `Note::AddressOfAnother`.
#[tokio::test]
async fn a_typed_or_former_address_that_moves_from_a_later_record_is_not_lost() {
    let world = World::start().await;
    let mut a = world.record("owner-a");
    a.contacts = vec![proved("moved-typed"), proved("moved-former")];
    let mut b = world.record("receiver-b");
    b.contacts = vec![proved("b-own")];
    world.import(&[a.clone(), b.clone()]).await;

    // Move both addresses from A to B as Typed and Former, with B placed BEFORE A in the portion.
    b.contacts = vec![
        proved("b-own"),
        contact("moved-typed", Standing::Typed),
        contact("moved-former", Standing::Former { proved_at: day(2) }),
    ];
    a.contacts = vec![proved("a-new")];
    let answers = world.import(&[b.clone(), a.clone()]).await;
    let ImportAnswer::Done {
        result: res_b,
        left_out,
        ..
    } = &answers[0]
    else {
        panic!("expected B to succeed: {:?}", answers[0]);
    };
    assert_eq!(*res_b, ImportResult::Updated, "{:?}", answers[0]);
    assert!(
        left_out.is_empty(),
        "moved addresses must not be left out: {left_out:?}"
    );
    assert_eq!(result(&answers[1]), Some(ImportResult::Updated));

    let b_contacts = world.store.contacts_of(b.id).await.unwrap();
    assert!(
        b_contacts
            .iter()
            .any(|c| c.contact == email("moved-typed") && c.used_for == EntranceUse::AwaitsProof),
        "B lost moved typed address: {b_contacts:?}"
    );
    assert!(
        b_contacts
            .iter()
            .any(|c| c.contact == email("moved-former") && c.used_for == EntranceUse::Former),
        "B lost moved former address: {b_contacts:?}"
    );
}

/// two last permanent owners cannot both lose their owner role/membership
/// or leave the organization without an active permanent owner in one portion.
#[tokio::test]
async fn two_last_owners_cannot_both_leave_or_block_in_one_portion() {
    let world = World::start().await;
    let org = world.organization;
    let mut alice = world.record("alice-owner");
    alice.memberships[0].roles[0].role = OWNER.to_owned();
    let mut bob = world.record("bob-owner");
    bob.memberships[0].roles[0].role = OWNER.to_owned();
    world.import(&[alice.clone(), bob.clone()]).await;

    // Subcase A: both owners lose membership in the same portion.
    let mut alice_leaves = alice.clone();
    alice_leaves.memberships.clear();
    let mut bob_leaves = bob.clone();
    bob_leaves.memberships.clear();
    let answers = world
        .import(&[alice_leaves.clone(), bob_leaves.clone()])
        .await;
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    assert_eq!(
        answers[1],
        ImportAnswer::Refused(ImportRefusal::LastOwner { organization: org }),
        "second last owner must not leave in the same portion: {answers:?}"
    );

    // Restore Alice as owner, then test Subcase B: A loses membership while B becomes blocked in
    // the same portion (both orders).
    assert_eq!(
        result(&world.one(&alice).await),
        Some(ImportResult::Updated)
    );
    let mut bob_blocked = bob.clone();
    bob_blocked.state = ImportedState::Blocked;
    let answers = world
        .import(&[alice_leaves.clone(), bob_blocked.clone()])
        .await;
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    assert_eq!(
        answers[1],
        ImportAnswer::Refused(ImportRefusal::LastOwner { organization: org }),
        "blocking the only remaining working owner in the same portion must be refused: {answers:?}"
    );

    // Restore Alice and test reverse order: [B blocked, A leaves].
    assert_eq!(
        result(&world.one(&alice).await),
        Some(ImportResult::Updated)
    );
    let answers = world
        .import(&[bob_blocked.clone(), alice_leaves.clone()])
        .await;
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    assert_eq!(
        answers[1],
        ImportAnswer::Refused(ImportRefusal::LastOwner { organization: org }),
        "active owner cannot leave when the other owner was blocked earlier in the portion: {answers:?}"
    );

    // Subcase C: when both owners are already blocked in DB, one may leave because the
    // other can still come back, and the very last blocked owner must stay.
    world
        .store
        .block_person(alice.id, Utc::now())
        .await
        .unwrap();
    let answers = world.import(&[alice_leaves, bob_leaves]).await;
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    assert_eq!(
        answers[1],
        ImportAnswer::Refused(ImportRefusal::LastOwner { organization: org }),
        "last blocked owner who could come back must stay: {answers:?}"
    );
}

/// a person who enrolled TOTP or an active passkey here must be refused with
/// `MergeHere` when the older system marks them merged, so 2FA is never silently lost.
#[tokio::test]
async fn merge_is_refused_when_person_enrolled_totp_or_passkey_here() {
    let world = World::start().await;
    let now = Utc::now();
    let staying = world.record("staying");
    let mut with_totp = world.record("with-totp");
    let mut with_passkey = world.record("with-passkey");
    let mut with_revoked_passkey = world.record("with-revoked");
    world
        .import(&[
            staying.clone(),
            with_totp.clone(),
            with_passkey.clone(),
            with_revoked_passkey.clone(),
        ])
        .await;

    // Enroll active TOTP for `with_totp`.
    let ring = SealingKeyRing::generate("key").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: with_totp.id,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "pg-test-realm", with_totp.id, 1)
            .unwrap(),
        recovery_code_hashes: vec!["h1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    world
        .store
        .stage_pending_totp(pending.clone())
        .await
        .unwrap();
    world
        .store
        .confirm_pending_totp(with_totp.id, pending.enrollment_id, 1, &Occasion::at(now))
        .await
        .unwrap();

    // Enroll active passkey for `with_passkey`, and a revoked passkey for `with_revoked_passkey`.
    let mk_passkey =
        |person_id: Uuid, cred: &str, revoked_at: Option<DateTime<Utc>>| PasskeyRecord {
            id: Uuid::now_v7(),
            person_id,
            rp_id: "example.org".to_owned(),
            credential_id: cred.to_owned(),
            credential_json: serde_json::json!({ "key": cred }),
            sign_count: 1,
            backup_eligible: true,
            backup_state: false,
            label: "Device".to_owned(),
            created_at: now,
            last_used_at: None,
            revoked_at,
        };
    world
        .store
        .add_passkey(
            mk_passkey(with_passkey.id, "cred-live", None),
            &Occasion::at(now),
        )
        .await
        .unwrap();
    world
        .store
        .add_passkey(
            mk_passkey(with_revoked_passkey.id, "cred-revoked", Some(now)),
            &Occasion::at(now),
        )
        .await
        .unwrap();

    for rec in [&mut with_totp, &mut with_passkey, &mut with_revoked_passkey] {
        rec.state = ImportedState::Merged { into: staying.id };
    }
    let answers = world
        .import(&[with_totp, with_passkey, with_revoked_passkey])
        .await;
    assert_eq!(
        answers[0],
        ImportAnswer::Refused(ImportRefusal::MergeHere),
        "person with active TOTP must not silently merge"
    );
    assert_eq!(
        answers[1],
        ImportAnswer::Refused(ImportRefusal::MergeHere),
        "person with active passkey must not silently merge"
    );
    assert_eq!(
        result(&answers[2]),
        Some(ImportResult::Updated),
        "revoked passkey does not block merge"
    );
}

/// `give_roles` must never assign a retired role.
#[tokio::test]
async fn retired_role_is_never_assigned_even_inside_give_roles() {
    let world = World::start().await;
    let owner = member(&world.store, world.organization, "boss").await;
    let newcomer = member(&world.store, world.organization, "newcomer").await;
    world
        .store
        .retire_role(
            world.organization,
            RoleActor::Person(Actor {
                person_id: owner.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            }),
            world.mechanic,
        )
        .await
        .unwrap();

    // High-level import refuses with UnknownRole.
    let rec = world.record("blocked-by-retired");
    assert_eq!(
        world.one(&rec).await,
        ImportAnswer::Refused(ImportRefusal::UnknownRole {
            organization: world.organization,
        })
    );

    // Direct `give_roles` must also refuse/skip retired roles (defense against concurrent retire).
    let terms = MembershipTerms {
        suspended: false,
        requires_second_factor: false,
        roles: [RoleAt {
            role: world.mechanic,
            place: world.organization,
        }]
        .into(),
    };
    let mut tx = world.store.db().identity_write().await.unwrap();
    let res = give_roles_for_test(
        &mut tx,
        &[(world.organization, newcomer.membership_id, &terms)],
        Utc::now(),
    )
    .await;
    assert!(
        matches!(res, Err(AuthError::Busy)),
        "give_roles must refuse a retired role: {res:?}"
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        role_names(&world.store, &newcomer).await,
        ["Owner"],
        "retired role must never be assigned by give_roles"
    );
}

/// `lock_people` must lock rows in ascending `id` order without a bitmap scan before
/// sorting.
#[tokio::test]
async fn lock_people_acquires_locks_in_ascending_id_order_without_bitmap_scan() {
    let world = World::start().await;
    let records: Vec<ImportedPerson> = (0..120)
        .map(|i| world.record(&format!("lock-p-{i}")))
        .collect();
    world.import(&records).await;
    let superuser = world.superuser().await;
    run(&superuser, "ANALYZE auth_reader.person".to_owned()).await;

    let mut ids: Vec<Uuid> = records.iter().take(40).map(|r| r.id).collect();
    ids.sort();
    let explain = format!("EXPLAIN {LOCK_PEOPLE_SQL}");
    let mut tx = world.store.db().identity_write().await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(tx.conn())
        .await
        .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(explain))
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let joined = plan.join("\n");
    assert!(
        !joined.contains("Bitmap Heap Scan"),
        "lock_people must not bitmap-scan person before locking:\n{joined}"
    );
    assert!(
        joined.contains("LockRows"),
        "lock_people must acquire row locks:\n{joined}"
    );

    // Runtime verification on separate connections: holding p_hi must let import_people lock p_lo
    // first before blocking on p_hi.
    let (p_lo, p_hi) = (ids[0], ids[1]);
    let mut holder = superuser.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM auth_reader.person WHERE id = $1 FOR NO KEY UPDATE")
        .bind(p_hi)
        .execute(&mut *holder)
        .await
        .unwrap();

    let mut update_hi = records.iter().find(|r| r.id == p_hi).unwrap().clone();
    update_hi.display_name = Some(ImportedName("hi-updated".to_owned()));
    let mut update_lo = records.iter().find(|r| r.id == p_lo).unwrap().clone();
    update_lo.display_name = Some(ImportedName("lo-updated".to_owned()));

    let store_bg = world.store.clone();
    let task = tokio::spawn(async move {
        // Pass [p_hi, p_lo] in reverse order; lock_people must still lock p_lo before p_hi!
        store_bg
            .import_people(&key(), &[update_hi, update_lo], Utc::now())
            .await
    });

    // Wait until import_people reaches p_lo and blocks on p_hi.
    let mut lo_locked = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let mut probe = superuser.begin().await.unwrap();
        let attempt =
            sqlx::query("SELECT 1 FROM auth_reader.person WHERE id = $1 FOR NO KEY UPDATE NOWAIT")
                .bind(p_lo)
                .execute(&mut *probe)
                .await;
        let _ = probe.rollback().await;
        if let Err(sqlx::Error::Database(db)) = attempt
            && db.code().as_deref() == Some("55P03")
        {
            lo_locked = true;
            break;
        }
    }
    holder.commit().await.unwrap();
    let answers = task.await.unwrap().unwrap();
    assert!(
        lo_locked,
        "p_lo must already be locked while import_people waits on p_hi"
    );
    assert_eq!(result(&answers[0]), Some(ImportResult::Updated));
    assert_eq!(result(&answers[1]), Some(ImportResult::Updated));
}

#[tokio::test]
async fn leaving_people_import_waiting_erasures_and_stay_active_after_give_back() {
    let world = World::start().await;
    let superuser = world.database.superuser().await;
    let now = Utc::now();
    let asked_at = now - Duration::days(5);
    let until = now + Duration::days(25);
    let expected_asked = asked_at.trunc_subsecs(6);
    let expected_until = until.trunc_subsecs(6);

    // Existing active owner (sole permanent owner) + existing active member + existing blocked member.
    let mut sole_owner = world.record("sole-owner");
    sole_owner.memberships[0].roles = vec![ImportedRole {
        role: OWNER.to_owned(),
        place: world.organization,
    }];
    let existing_active = world.record("existing-active");
    let mut existing_blocked = world.record("existing-blocked");
    existing_blocked.state = ImportedState::Blocked;
    for rec in [&sole_owner, &existing_active, &existing_blocked] {
        assert_eq!(result(&world.one(rec).await), Some(ImportResult::Created));
    }

    // Prepare a brand-new leaving person, transitions for active/blocked/owner, and an invalid one.
    let mut brand_new = world.record("new-leaving");
    brand_new.state = ImportedState::Leaving { asked_at, until };
    let mut active_to_leaving = existing_active.clone();
    active_to_leaving.state = ImportedState::Leaving { asked_at, until };
    let mut blocked_to_leaving = existing_blocked.clone();
    blocked_to_leaving.state = ImportedState::Leaving { asked_at, until };
    let mut owner_to_leaving = sole_owner.clone();
    owner_to_leaving.state = ImportedState::Leaving { asked_at, until };
    let mut bad_dates = world.record("bad-dates");
    bad_dates.state = ImportedState::Leaving {
        asked_at: until,
        until: asked_at,
    };
    let batch = [
        brand_new.clone(),
        active_to_leaving.clone(),
        blocked_to_leaving.clone(),
        owner_to_leaving.clone(),
        bad_dates.clone(),
    ];

    // 1. Rehearsal (--check) matches the real import and writes nothing.
    let mut rehearsal = Rehearsal::default();
    let check_answers = world
        .store
        .rehearse_import(&key(), &batch, &mut rehearsal, now)
        .await
        .unwrap();
    assert_eq!(result(&check_answers[0]), Some(ImportResult::Created));
    assert_eq!(result(&check_answers[1]), Some(ImportResult::Updated));
    assert_eq!(result(&check_answers[2]), Some(ImportResult::Updated));
    assert_eq!(
        check_answers[3],
        ImportAnswer::Refused(ImportRefusal::LastOwner {
            organization: world.organization,
        })
    );
    assert_eq!(
        check_answers[4],
        ImportAnswer::Refused(ImportRefusal::ReturnBeforeRequest)
    );
    let waiting_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.erasure_request WHERE stage = 'waiting'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(waiting_before, 0, "rehearsal must not write erasure rows");

    // 2. Real import produces identical answers and real waiting erasure_request rows.
    let real_answers = world.import(&batch).await;
    assert_eq!(real_answers, check_answers);

    for (rec, expected_blocked) in [
        (&brand_new, false),
        (&active_to_leaving, false),
        (&blocked_to_leaving, true),
    ] {
        let status: String =
            sqlx::query_scalar("SELECT status FROM auth_reader.person WHERE id = $1")
                .bind(rec.id)
                .fetch_one(&superuser)
                .await
                .unwrap();
        assert_eq!(status, "leaving");
        let open = world
            .store
            .find_open_erasure_of(rec.id)
            .await
            .unwrap()
            .expect("waiting erasure must exist");
        assert_ne!(open.erasure.id, rec.id);
        assert_eq!(open.erasure.asked_at, expected_asked);
        assert_eq!(open.erasure.blocked, expected_blocked);
        assert_eq!(
            open.erasure.stage,
            Stage::Waiting {
                until: expected_until,
                restart: None,
            }
        );
    }

    // Sole permanent owner stayed active with no erasure request.
    assert!(
        world
            .store
            .find_open_erasure_of(sole_owner.id)
            .await
            .unwrap()
            .is_none()
    );

    // 3. Idempotent repeat does not duplicate erasure_request rows and keeps nothing.
    let repeat = world
        .import(&[
            brand_new.clone(),
            active_to_leaving.clone(),
            blocked_to_leaving.clone(),
        ])
        .await;
    for answer in &repeat {
        assert_eq!(result(answer), Some(ImportResult::Unchanged));
        assert!(kept(answer).is_empty(), "{answer:?}");
    }
    let count_after_repeat: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.erasure_request")
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(count_after_repeat, 3);

    // 4. give_back returns brand_new to Active and blocked_to_leaving to Blocked; re-running
    //    import_people MUST NOT move either of them back into leaving!
    let new_erasure = world
        .store
        .find_open_erasure_of(brand_new.id)
        .await
        .unwrap()
        .unwrap()
        .erasure
        .id;
    let blocked_erasure = world
        .store
        .find_open_erasure_of(blocked_to_leaving.id)
        .await
        .unwrap()
        .unwrap()
        .erasure
        .id;
    let gb_time = now + Duration::minutes(5);
    world.store.give_back(new_erasure, gb_time).await.unwrap();
    world
        .store
        .give_back(blocked_erasure, gb_time)
        .await
        .unwrap();

    let after_gb = world
        .import(&[
            brand_new.clone(),
            active_to_leaving.clone(),
            blocked_to_leaving.clone(),
        ])
        .await;
    assert_eq!(result(&after_gb[0]), Some(ImportResult::Unchanged));
    assert_eq!(kept(&after_gb[0]), BTreeSet::from([Part::State]));
    assert!(matches!(
        after_gb[0],
        ImportAnswer::Done {
            outlook: SignInOutlook::Password,
            ..
        }
    ));
    assert_eq!(result(&after_gb[1]), Some(ImportResult::Unchanged));
    assert!(kept(&after_gb[1]).is_empty());
    assert_eq!(result(&after_gb[2]), Some(ImportResult::Unchanged));
    assert_eq!(kept(&after_gb[2]), BTreeSet::from([Part::State]));
    assert!(matches!(
        after_gb[2],
        ImportAnswer::Done {
            outlook: SignInOutlook::Blocked,
            ..
        }
    ));

    for (person_id, expected_status) in [
        (brand_new.id, "active"),
        (active_to_leaving.id, "leaving"),
        (blocked_to_leaving.id, "blocked"),
    ] {
        let status: String =
            sqlx::query_scalar("SELECT status FROM auth_reader.person WHERE id = $1")
                .bind(person_id)
                .fetch_one(&superuser)
                .await
                .unwrap();
        assert_eq!(status, expected_status);
    }
    assert!(
        world
            .store
            .find_open_erasure_of(brand_new.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        world
            .store
            .find_open_erasure_of(blocked_to_leaving.id)
            .await
            .unwrap()
            .is_none()
    );
    let count_after_gb: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.erasure_request")
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(count_after_gb, 3, "give_back must not be undone by repeat");
}

#[tokio::test]
async fn two_thousand_leaving_people_import_in_batches_of_five_hundred() {
    let world = World::start().await;
    let superuser = world.database.superuser().await;
    let now = Utc::now();
    let asked_at = (now - Duration::days(3)).trunc_subsecs(6);
    let until = (now + Duration::days(27)).trunc_subsecs(6);

    let records: Vec<ImportedPerson> = (0..2_000)
        .map(|i| {
            let mut rec = world.record(&format!("leaving-{i:04}"));
            rec.state = ImportedState::Leaving { asked_at, until };
            rec
        })
        .collect();

    // 1. Rehearsal over all 2,000 people writes nothing.
    let mut rehearsal = Rehearsal::default();
    let rehearsed = world
        .store
        .rehearse_import(&key(), &records, &mut rehearsal, now)
        .await
        .unwrap();
    assert_eq!(rehearsed.len(), 2_000);
    assert!(rehearsed.iter().all(|a| {
        matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Created,
                outlook: SignInOutlook::Erased,
                ..
            }
        )
    }));
    let rows_after_rehearsal: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.erasure_request")
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(rows_after_rehearsal, 0);

    // 2. Import all 2,000 in one call (internally chunked into 4 x 500 batches of
    //    import_waiting_erasures inside the same transaction).
    let started = std::time::Instant::now();
    let answers = world.import(&records).await;
    let elapsed = started.elapsed();
    eprintln!("2,000 leaving people import elapsed: {elapsed:?}");
    assert_eq!(answers.len(), 2_000);
    assert!(answers.iter().all(|a| {
        matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Created,
                outlook: SignInOutlook::Erased,
                ..
            }
        )
    }));
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "2,000 leaving people import took too long: {elapsed:?}"
    );

    let (leaving_count, waiting_count, exact_dates_count): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT count(*) FROM auth_reader.person WHERE status = 'leaving'),
            (SELECT count(*) FROM auth_reader.erasure_request WHERE stage = 'waiting'),
            (SELECT count(*) FROM auth_reader.erasure_request
             WHERE stage = 'waiting' AND asked_at = $1 AND until = $2)
        "#,
    )
    .bind(asked_at)
    .bind(until)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(leaving_count, 2_000);
    assert_eq!(waiting_count, 2_000);
    assert_eq!(exact_dates_count, 2_000);

    // 3. Idempotent repeat over all 2,000 people leaves everything unchanged with zero duplicates.
    let repeated = world.import(&records).await;
    assert!(repeated.iter().all(|a| {
        matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Unchanged,
                kept,
                outlook: SignInOutlook::Erased,
                ..
            } if kept.is_empty()
        )
    }));
    let waiting_after_repeat: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.erasure_request WHERE stage = 'waiting'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(waiting_after_repeat, 2_000);
}

/// Snapshot row counts for EVERY table declared in `crate::TABLES`.
async fn all_table_row_counts(superuser: &PgPool) -> Vec<(&'static str, i64)> {
    let mut counts = Vec::with_capacity(crate::TABLES.len());
    for table in crate::TABLES {
        let sql = format!("SELECT count(*) FROM auth_reader.{}", table.name);
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(superuser)
            .await
            .unwrap();
        counts.push((table.name, n));
    }
    counts
}

#[tokio::test]
async fn dry_run_rehearsal_leaves_row_counts_identical_across_all_schema_tables() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    // Seed one existing imported person so dry-run exercises unchanged, update, create, conflict,
    // bad password policy, and leaving records together.
    let existing = world.record("already-here");
    let seed_batch = Uuid::now_v7();
    let seeded = world
        .store
        .import_people_batch(seed_batch, &key(), std::slice::from_ref(&existing), now)
        .await
        .unwrap();
    assert_eq!(result(&seeded[0]), Some(ImportResult::Created));

    let before = all_table_row_counts(&superuser).await;

    let brand_new = world.record("brand-new");
    let mut conflict = world.record("conflict-same-email");
    conflict.contacts = vec![proved("brand-new")];
    let mut leaving = world.record("dry-leaving");
    leaving.state = ImportedState::Leaving {
        asked_at: now - Duration::days(1),
        until: now + Duration::days(29),
    };
    let mut no_pw = world.record("bad-password-policy");
    no_pw.password = ImportedPassword::from_hash("$2b$12$notallowedbcrypt");
    assert!(no_pw.password.is_none());

    let mut rehearsal = Rehearsal::default();
    let answers = world
        .store
        .rehearse_import(
            &key(),
            &[existing, brand_new, conflict, leaving, no_pw],
            &mut rehearsal,
            now,
        )
        .await
        .unwrap();
    assert_eq!(result(&answers[0]), Some(ImportResult::Unchanged));
    assert_eq!(result(&answers[1]), Some(ImportResult::Created));
    assert!(matches!(
        answers[2],
        ImportAnswer::Refused(ImportRefusal::AddressTaken { .. })
    ));
    assert_eq!(result(&answers[3]), Some(ImportResult::Created));
    assert_eq!(result(&answers[4]), Some(ImportResult::Created));

    let after = all_table_row_counts(&superuser).await;
    assert_eq!(
        after, before,
        "dry-run rehearsal must not insert, update, or delete a single row in any schema table"
    );
}

#[tokio::test]
async fn batch_rollback_removes_untouched_people_and_allows_clean_reimport() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    // Publish a consent document so batch B1 also writes `consent_dossier` + `consent_entry`.
    let doc_key = DocumentKey {
        organization: Some(world.organization),
        code: Code::new("terms").unwrap(),
    };
    world
        .store
        .publish_document(
            doc_key.clone(),
            NewVersion {
                label: VersionLabel::new("v1").unwrap(),
                in_force_from: day(1),
                accept_again: true,
                lasts_days: None,
                texts: vec![Text {
                    language: Language::new("en").unwrap(),
                    digest: TextDigest::of(b"terms v1"),
                    link: TextLink::new("https://example.org/terms/v1").unwrap(),
                }],
            },
        )
        .await
        .unwrap();

    // Batch B2 (unrelated) must remain completely untouched when B1 is rolled back.
    let batch_keep = Uuid::now_v7();
    let keeper = world.record("keeper");
    world
        .store
        .import_people_batch(batch_keep, &key(), std::slice::from_ref(&keeper), now)
        .await
        .unwrap();

    let mut alice = world.record("alice-rb");
    alice.consents.push(ImportedConsent {
        document: doc_key,
        version: VersionLabel::new("v1").unwrap(),
        language: Language::new("en").unwrap(),
        method: Code::new("checkbox_web").unwrap(),
        accepted_at: day(2),
        withdrawn_at: None,
    });
    let mut bob = world.record("bob-rb");
    bob.state = ImportedState::Blocked;

    let batch_rollback = Uuid::now_v7();
    let answers = world
        .store
        .import_people_batch(batch_rollback, &key(), &[alice.clone(), bob.clone()], now)
        .await
        .unwrap();
    assert_eq!(result(&answers[0]), Some(ImportResult::Created));
    assert_eq!(result(&answers[1]), Some(ImportResult::Created));

    // 1. Dry-run rollback reports both eligible and writes ZERO rows anywhere.
    let counts_before_dry = all_table_row_counts(&superuser).await;
    let dry = world
        .store
        .rollback_import_batch(
            batch_rollback,
            &key(),
            RollbackOptions {
                dry_run: true,
                skip_active: false,
            },
            now,
        )
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.batch_id, batch_rollback);
    assert_eq!(dry.found, 2);
    assert_eq!(dry.eligible, 2);
    assert_eq!(dry.rolled_back, 0);
    assert!(!dry.aborted);
    assert!(dry.skipped_active.is_empty());
    assert_eq!(all_table_row_counts(&superuser).await, counts_before_dry);

    // 2. Real rollback cleanly removes Alice and Bob while leaving `keeper` intact.
    let done = world
        .store
        .rollback_import_batch(batch_rollback, &key(), RollbackOptions::default(), now)
        .await
        .unwrap();
    assert!(!done.dry_run);
    assert_eq!(done.found, 2);
    assert_eq!(done.eligible, 2);
    assert_eq!(done.rolled_back, 2);
    assert!(!done.aborted);
    assert!(done.skipped_active.is_empty());

    for gone_id in [alice.id, bob.id] {
        assert!(world.store.find_person(gone_id).await.unwrap().is_none());
        let leftover: i64 = sqlx::query_scalar(
            r#"
            SELECT (SELECT count(*) FROM auth_reader.person WHERE id = $1)
                 + (SELECT count(*) FROM auth_reader.contact WHERE person_id = $1)
                 + (SELECT count(*) FROM auth_reader.password_credential WHERE person_id = $1)
                 + (SELECT count(*) FROM auth_reader.membership WHERE person_id = $1)
                 + (SELECT count(*) FROM auth_reader.consent_dossier WHERE person_id = $1)
                 + (SELECT count(*) FROM auth_reader.imported_person WHERE person_id = $1)
            "#,
        )
        .bind(gone_id)
        .fetch_one(&superuser)
        .await
        .unwrap();
        assert_eq!(leftover, 0, "rolled-back person {gone_id} left stray rows");
    }
    assert!(world.store.find_person(keeper.id).await.unwrap().is_some());

    // 3. Re-importing the SAME UUIDs and emails under a new batch succeeds cleanly as `Created`.
    let batch_retry = Uuid::now_v7();
    let reimported = world
        .store
        .import_people_batch(
            batch_retry,
            &key(),
            &[alice, bob],
            now + Duration::seconds(5),
        )
        .await
        .unwrap();
    assert_eq!(result(&reimported[0]), Some(ImportResult::Created));
    assert_eq!(result(&reimported[1]), Some(ImportResult::Created));

    // 4. Repeating rollback on the already-rolled-back batch is safely idempotent (found = 0).
    let repeat = world
        .store
        .rollback_import_batch(batch_rollback, &key(), RollbackOptions::default(), now)
        .await
        .unwrap();
    assert_eq!(
        (repeat.found, repeat.rolled_back, repeat.aborted),
        (0, 0, false)
    );
}

#[tokio::test]
async fn batch_rollback_is_fail_closed_for_active_or_modified_people() {
    let world = World::start().await;
    let superuser = world.superuser().await;
    let now = Utc::now().trunc_subsecs(6);

    let untouched = world.record("rb-untouched");
    let signed_in = world.record("rb-signed-in");
    let added_contact = world.record("rb-new-contact");
    let enrolled_totp = world.record("rb-totp");
    let erasing = world.record("rb-erasing");
    let mut updated_later = world.record("rb-later-batch");

    let batch_id = Uuid::now_v7();
    let answers = world
        .store
        .import_people_batch(
            batch_id,
            &key(),
            &[
                untouched.clone(),
                signed_in.clone(),
                added_contact.clone(),
                enrolled_totp.clone(),
                erasing.clone(),
                updated_later.clone(),
            ],
            now,
        )
        .await
        .unwrap();
    assert!(
        answers
            .iter()
            .all(|a| result(a) == Some(ImportResult::Created))
    );

    // 1. `signed_in` signs in -> sets `first_signed_in_at` and creates a `session` row.
    let signed_member = world
        .store
        .find_member(world.organization, signed_in.id)
        .await
        .unwrap()
        .unwrap();
    let sign_in_at = now + Duration::seconds(1);
    let refresh = RefreshRow::open(
        Uuid::now_v7(),
        "https://example.org".to_owned(),
        &OsEntropy,
        sign_in_at,
    )
    .unwrap();
    world
        .store
        .open_session(NewSession {
            dpop_jkt: None,
            tenant_id: world.organization,
            place_id: world.organization,
            membership_id: signed_member.membership_id,
            person_id: signed_in.id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: signed_member.person_epoch,
            membership_epoch: signed_member.session_epoch,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            new_device: None,
            now: sign_in_at,
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
        })
        .await
        .unwrap();

    // 2. `added_contact` adds a new contact after import.
    world
        .store
        .add_contact(
            added_contact.id,
            &email("rb-extra-contact"),
            now + Duration::seconds(2),
        )
        .await
        .unwrap();

    // 3. `enrolled_totp` stages a TOTP enrollment after import.
    let ring = SealingKeyRing::generate("k1").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    world
        .store
        .stage_pending_totp(PendingTotpEnrollment {
            enrollment_id: Uuid::now_v7(),
            person_id: enrolled_totp.id,
            next_credential_version: 1,
            algorithm: TotpAlgorithm::Sha1,
            encrypted_seed: secret
                .seal_at_rest(&ring, "pg-test-realm", enrolled_totp.id, 1)
                .unwrap(),
            recovery_code_hashes: vec!["h1".to_owned()],
            created_at: now + Duration::seconds(3),
            expires_at: now + Duration::minutes(15),
        })
        .await
        .unwrap();

    // 4. `erasing` opens a waiting erasure request.
    world
        .store
        .request_erasure(
            ErasureAsk {
                id: Uuid::now_v7(),
                person: erasing.id,
                by: oxi_auth_core::erasure::By::Operator,
                grace: oxi_auth_core::erasure::Grace::None,
                due_by: None,
            },
            now + Duration::seconds(4),
        )
        .await
        .unwrap();

    // 5. `updated_later` is updated by a subsequent import batch.
    updated_later.display_name = Some(ImportedName("Updated Later".to_owned()));
    let later_batch = Uuid::now_v7();
    let updated = world
        .store
        .import_people_batch(
            later_batch,
            &key(),
            std::slice::from_ref(&updated_later),
            now + Duration::seconds(5),
        )
        .await
        .unwrap();
    assert_eq!(result(&updated[0]), Some(ImportResult::Updated));

    // Default rollback (`skip_active = false`): MUST abort fail-closed with ZERO writes.
    let before_abort = all_table_row_counts(&superuser).await;
    let aborted = world
        .store
        .rollback_import_batch(batch_id, &key(), RollbackOptions::default(), now)
        .await
        .unwrap();
    assert!(aborted.aborted);
    assert_eq!(aborted.found, 6);
    assert_eq!(aborted.eligible, 1);
    assert_eq!(aborted.rolled_back, 0);
    assert_eq!(aborted.skipped_active.len(), 5);
    assert_eq!(
        all_table_row_counts(&superuser).await,
        before_abort,
        "fail-closed abort must write zero rows"
    );

    let reasons_of = |person_id: Uuid| -> &BTreeSet<RollbackSkipReason> {
        &aborted
            .skipped_active
            .iter()
            .find(|item| item.person_id == person_id)
            .expect("person must appear in skipped_active")
            .reasons
    };
    assert!(reasons_of(signed_in.id).contains(&RollbackSkipReason::SignedIn));
    assert!(reasons_of(signed_in.id).contains(&RollbackSkipReason::HasSessions));
    assert!(reasons_of(added_contact.id).contains(&RollbackSkipReason::ContactsChanged));
    assert!(reasons_of(enrolled_totp.id).contains(&RollbackSkipReason::HasFactors));
    assert!(reasons_of(erasing.id).contains(&RollbackSkipReason::HasErasure));
    assert!(reasons_of(updated_later.id).contains(&RollbackSkipReason::UpdatedByLaterBatch));

    // Direct SQL defense-in-depth: `rollback_imported_people` refuses a signed-in person with 23514.
    let mut tx = world.store.db().identity_write().await.unwrap();
    let direct_err = sqlx::query_scalar::<_, i64>("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&[signed_in.id][..])
        .fetch_one(tx.conn())
        .await
        .expect_err("SECURITY DEFINER function must refuse signed-in person");
    assert_eq!(
        direct_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("23514")
    );
    drop(tx);

    // Explicit `--skip-active`: rolls back ONLY `untouched` and preserves all 5 active/modified users.
    let partial = world
        .store
        .rollback_import_batch(
            batch_id,
            &key(),
            RollbackOptions {
                dry_run: false,
                skip_active: true,
            },
            now,
        )
        .await
        .unwrap();
    assert!(!partial.aborted);
    assert_eq!(partial.found, 6);
    assert_eq!(partial.eligible, 1);
    assert_eq!(partial.rolled_back, 1);
    assert_eq!(partial.skipped_active.len(), 5);
    assert!(
        world
            .store
            .find_person(untouched.id)
            .await
            .unwrap()
            .is_none()
    );
    for stayed in [
        signed_in.id,
        added_contact.id,
        enrolled_totp.id,
        erasing.id,
        updated_later.id,
    ] {
        assert!(
            world.store.find_person(stayed).await.unwrap().is_some(),
            "active/modified person {stayed} must remain intact after --skip-active rollback"
        );
    }
}

#[tokio::test]
async fn batch_rollback_preserves_last_permanent_owner() {
    let world = World::start().await;
    let now = Utc::now().trunc_subsecs(6);

    // Import two permanent owners into `world.organization` (which currently has no other owner).
    let mut owner_a = world.record("owner-a");
    owner_a.memberships[0].roles = vec![ImportedRole {
        role: OWNER.to_owned(),
        place: world.organization,
    }];
    let mut owner_b = world.record("owner-b");
    owner_b.memberships[0].roles = vec![ImportedRole {
        role: OWNER.to_owned(),
        place: world.organization,
    }];
    let batch_id = Uuid::now_v7();
    let imported = world
        .store
        .import_people_batch(batch_id, &key(), &[owner_a.clone(), owner_b.clone()], now)
        .await
        .unwrap();
    assert!(
        imported
            .iter()
            .all(|a| result(a) == Some(ImportResult::Created))
    );

    // Rolling back with `--skip-active` removes at most 1 owner and protects the last surviving
    // permanent owner with `RollbackSkipReason::LastOwner`.
    let report = world
        .store
        .rollback_import_batch(
            batch_id,
            &key(),
            RollbackOptions {
                dry_run: false,
                skip_active: true,
            },
            now,
        )
        .await
        .unwrap();
    assert!(!report.aborted);
    assert_eq!(report.found, 2);
    assert_eq!(report.rolled_back, 1);
    assert_eq!(report.skipped_active.len(), 1);
    assert!(
        report.skipped_active[0]
            .reasons
            .contains(&RollbackSkipReason::LastOwner)
    );
    let survivor = report.skipped_active[0].person_id;
    assert!(world.store.find_person(survivor).await.unwrap().is_some());
}
