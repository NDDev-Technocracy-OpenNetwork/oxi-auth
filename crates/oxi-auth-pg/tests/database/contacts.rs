//! Contacts of people: who gets an address, when it signs in, and how it goes away.

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::contact::{Contact, ContactError, DefaultCountry, Phone};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time::{CODE_ATTEMPTS, CodeChannel, CodePurpose, OneTimeCode};
use oxi_auth_core::people::{EntranceUse, Member, StoredContact};
use oxi_auth_core::ports::{
    AuditStore, ContactStore, CredentialStore, FactorStore, LetterStore, OneTimeStore,
};
use oxi_auth_core::recovery::{OLDER_WINS_GRACE, RemovalOutcome, RemovalProof};
use oxi_auth_core::secret::SealingKeyRing;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::support::{Database, Target, email, member, run, tenant};
use crate::PgAuthStore;
use crate::store::{confirm_contact, remove_contact};

struct World {
    store: PgAuthStore,
    organization: Uuid,
    alice: Member,
    bob: Member,
    database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let organization = tenant(&store).await;
        Self {
            alice: member(&store, organization, "alice").await,
            bob: member(&store, organization, "bob").await,
            database,
            store,
            organization,
        }
    }

    async fn add(&self, who: &Member, contact: &Contact) -> StoredContact {
        let added = self.store.add_contact(who.person_id, contact, Utc::now());
        added.await.unwrap()
    }

    async fn confirm(&self, who: &Member, contact_id: Uuid) -> AuthResult<StoredContact> {
        let store = &self.store;
        store
            .confirm_contact(who.person_id, contact_id, &Occasion::at(Utc::now()))
            .await
    }

    async fn all(&self, who: &Member) -> Vec<StoredContact> {
        self.store.contacts_of(who.person_id).await.unwrap()
    }

    /// The addresses of a person with `*` at the main one and `?` at an unproved one.
    async fn listed(&self, who: &Member) -> Vec<String> {
        let contacts = self.all(who).await;
        let show = |stored: &StoredContact| {
            let name = stored.contact.key().split('@').next().unwrap();
            let main = if stored.is_primary { "*" } else { "" };
            let unproved = if stored.verified_at.is_none() {
                "?"
            } else {
                ""
            };
            format!("{name}{main}{unproved}")
        };
        contacts.iter().map(show).collect()
    }

    async fn signs_in(&self, contact: &Contact) -> Option<Uuid> {
        let found = self
            .store
            .find_for_password(self.organization, contact)
            .await;
        found.unwrap().map(|subject| subject.member.person_id)
    }

    /// The address of Bob becomes a former one of Alice, as merging the two would leave it.
    async fn merge_bob_into_alice(&self) {
        run(
            &self.database.superuser().await,
            format!(
                "UPDATE auth_reader.contact SET person_id = '{}', use = 'former', is_primary = false
                 WHERE person_id = '{}'",
                self.alice.person_id, self.bob.person_id
            ),
        )
        .await;
    }
}

fn phone(number: &str) -> Contact {
    let country: DefaultCountry = "US".parse().unwrap();
    Phone::parse(number, country).unwrap().into()
}

#[tokio::test]
async fn a_typed_address_belongs_to_whoever_proves_it() {
    let world = World::start().await;
    let shared = email("shared");
    let of_alice = world.add(&world.alice, &shared).await;
    let of_bob = world.add(&world.bob, &shared).await;
    assert_eq!(world.add(&world.alice, &shared).await.id, of_alice.id);
    assert_eq!(world.listed(&world.alice).await, ["alice*", "shared?"]);
    assert_eq!(world.signs_in(&shared).await, None);
    assert_eq!(world.store.find_by_contact(&shared).await.unwrap(), None);

    let proved = world.confirm(&world.bob, of_bob.id).await.unwrap();
    assert!(proved.verified_at.is_some() && !proved.is_primary);
    assert_eq!(world.signs_in(&shared).await, Some(world.bob.person_id));
    let late = world.confirm(&world.alice, of_alice.id).await;
    assert!(matches!(late, Err(AuthError::ContactTaken)), "{late:?}");
    let again = world.confirm(&world.bob, of_bob.id).await.unwrap();
    assert_eq!(again, proved, "proving twice changes nothing");
    assert_eq!(world.add(&world.bob, &shared).await, proved);
}

#[tokio::test]
async fn the_number_of_a_strangers_contact_finds_nothing() {
    let world = World::start().await;
    let of_bob = world.add(&world.bob, &email("new")).await.id;
    let alice = world.alice.person_id;
    for answer in [
        world.confirm(&world.alice, of_bob).await.map(|_| ()),
        world.store.make_primary(alice, of_bob).await,
        world
            .store
            .remove_contact(
                alice,
                of_bob,
                RemovalProof::default(),
                &Occasion::at(Utc::now()),
            )
            .await
            .map(|_| ()),
    ] {
        assert!(matches!(answer, Err(AuthError::NotFound(_))), "{answer:?}");
    }
    assert_eq!(world.listed(&world.bob).await, ["bob*", "new?"]);
}

/// Both see a free address, then one of them has to wait for the other.
#[tokio::test]
async fn of_two_people_who_prove_one_address_at_once_one_is_refused() {
    let world = World::start().await;
    let shared = email("shared");
    let ids = [
        (
            world.alice.person_id,
            world.add(&world.alice, &shared).await.id,
        ),
        (world.bob.person_id, world.add(&world.bob, &shared).await.id),
    ];
    let prove = |(person_id, contact_id): (Uuid, Uuid)| {
        let db = world.store.db().clone();
        async move {
            let mut tx = db.identity_write().await?;
            let proved =
                confirm_contact(&mut tx, person_id, contact_id, &Occasion::at(Utc::now())).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.finish(proved).await
        }
    };
    let answers = tokio::join!(prove(ids[0]), prove(ids[1]));
    let refused = match answers {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => err,
        both => panic!("{both:?}"),
    };
    assert!(matches!(refused, AuthError::ContactTaken), "{refused:?}");
}

#[tokio::test]
async fn proving_a_former_address_brings_the_same_row_back() {
    let world = World::start().await;
    world.merge_bob_into_alice().await;
    let bobs = email("bob");
    let former = world.store.find_by_contact(&bobs).await.unwrap().unwrap();
    assert_eq!(former.used_for, EntranceUse::Former);
    assert_eq!(world.signs_in(&bobs).await, None);
    let refused = world
        .store
        .make_primary(world.alice.person_id, former.id)
        .await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "{refused:?}"
    );
    let refused = world
        .store
        .remove_contact(
            world.alice.person_id,
            former.id,
            RemovalProof::default(),
            &Occasion::at(Utc::now()),
        )
        .await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "{refused:?}"
    );

    let typed = world.add(&world.alice, &bobs).await;
    assert_ne!(typed.id, former.id);
    let proved = world.confirm(&world.alice, typed.id).await.unwrap();
    assert_eq!(
        (proved.id, proved.used_for),
        (former.id, EntranceUse::SignIn)
    );
    assert_eq!(world.listed(&world.alice).await, ["alice*", "bob"]);
    assert_eq!(world.signs_in(&bobs).await, Some(world.alice.person_id));
}

#[tokio::test]
async fn a_former_address_of_somebody_else_stays_taken() {
    let world = World::start().await;
    world.merge_bob_into_alice().await;
    let carol = member(&world.store, world.organization, "carol").await;
    let typed = world.add(&carol, &email("bob")).await;
    let refused = world.confirm(&carol, typed.id).await;
    assert!(
        matches!(refused, Err(AuthError::ContactTaken)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn every_kind_has_its_own_main_address() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let second = world.add(&world.alice, &email("second")).await;
    let refused = world.store.make_primary(alice, second.id).await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "{refused:?}"
    );
    world.confirm(&world.alice, second.id).await.unwrap();
    let mobile = phone("202 555 0104");
    let number = world.add(&world.alice, &mobile).await;
    let number = world.confirm(&world.alice, number.id).await.unwrap();
    assert!(number.is_primary, "the first phone number");
    let spelled_otherwise = phone("+1 (202) 555-0104");
    assert_eq!(world.signs_in(&spelled_otherwise).await, Some(alice));

    world.store.make_primary(alice, second.id).await.unwrap();
    let listed = world.listed(&world.alice).await;
    assert_eq!(listed, ["alice", "second*", "+12025550104*"]);
    let outcome = world
        .store
        .remove_contact(
            alice,
            second.id,
            RemovalProof::default(),
            &Occasion::at(Utc::now()),
        )
        .await
        .unwrap();
    assert_eq!(outcome, RemovalOutcome::Removed);
    let listed = world.listed(&world.alice).await;
    assert_eq!(listed, ["alice*", "+12025550104*"]);
}

#[tokio::test]
async fn the_last_way_to_sign_in_stays() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let now = Utc::now();
    let typed = world.add(&world.alice, &email("typed")).await;
    let main = world.all(&world.alice).await.remove(0);
    let refused = world
        .store
        .remove_contact(alice, main.id, RemovalProof::default(), &Occasion::at(now))
        .await;
    assert!(
        matches!(refused, Err(AuthError::LastAuthMethodGuard)),
        "an unproved address is no way in: {refused:?}"
    );
    let removed = world
        .store
        .remove_contact(alice, typed.id, RemovalProof::default(), &Occasion::at(now))
        .await
        .unwrap();
    assert_eq!(removed, RemovalOutcome::Removed);
    world
        .store
        .link_external(
            PersonHere {
                person_id: alice,
                tenant_id: world.alice.tenant_id,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "alice".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let removed = world
        .store
        .remove_contact(alice, main.id, RemovalProof::default(), &Occasion::at(now))
        .await
        .unwrap();
    assert_eq!(removed, RemovalOutcome::Removed);
    assert_eq!(world.all(&world.alice).await, []);
}

/// Two devices, two addresses, each removes the other one.
#[tokio::test]
async fn two_devices_do_not_remove_both_addresses() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let second = world.add(&world.alice, &email("second")).await;
    world.confirm(&world.alice, second.id).await.unwrap();
    let ids: Vec<Uuid> = world.all(&world.alice).await.iter().map(|c| c.id).collect();
    let now = Utc::now();
    let remove = |contact_id: Uuid| {
        let db = world.store.db().clone();
        async move {
            let mut tx = db.identity_write().await?;
            let removed = remove_contact(
                &mut tx,
                alice,
                contact_id,
                RemovalProof::default(),
                &Occasion::at(now),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            tx.finish(removed).await
        }
    };
    let answers = tokio::join!(remove(ids[0]), remove(ids[1]));
    let refused = match answers {
        (Ok(RemovalOutcome::Removed), Err(err)) | (Err(err), Ok(RemovalOutcome::Removed)) => err,
        both => panic!("{both:?}"),
    };
    assert!(
        matches!(refused, AuthError::LastAuthMethodGuard),
        "{refused:?}"
    );
}

#[tokio::test]
async fn keys_the_current_rule_would_not_give_are_reported() {
    let world = World::start().await;
    let number = world.add(&world.alice, &phone("+12025550105")).await;
    let sound = world.store.check_contact_keys().await.unwrap();
    assert_eq!((sound.checked, sound.wrong), (3, Vec::new()));

    let main = world.all(&world.alice).await.remove(0);
    let superuser = world.database.superuser().await;
    for (id, key) in [(main.id, "ALICE@example.org"), (number.id, "2025550105")] {
        let sql = format!("UPDATE auth_reader.contact SET value_key = '{key}' WHERE id = '{id}'");
        run(&superuser, sql).await;
    }
    let report = world.store.check_contact_keys().await.unwrap();
    assert_eq!(report.checked, 3);
    assert_eq!(
        report.wrong,
        [
            (main.id, ContactError::StoredKeyOutdated),
            (number.id, ContactError::StoredKeyMalformed)
        ]
    );
}

fn enroll_totp(person_id: Uuid, version: u64, now: DateTime<Utc>) -> PendingTotpEnrollment {
    let ring = SealingKeyRing::generate("key").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id,
        next_credential_version: version,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "pg-test-realm", person_id, version)
            .unwrap(),
        recovery_code_hashes: vec!["h1".to_owned()],
        created_at: now,
        expires_at: now + TimeDelta::minutes(10),
    }
}

fn passkey_at(person_id: Uuid, credential_id: &str, created_at: DateTime<Utc>) -> PasskeyRecord {
    PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: "example.org".to_owned(),
        credential_id: credential_id.to_owned(),
        credential_json: serde_json::json!({ "key": credential_id }),
        sign_count: 0,
        backup_eligible: true,
        backup_state: true,
        label: credential_id.to_owned(),
        created_at,
        last_used_at: None,
        revoked_at: None,
    }
}

#[tokio::test]
async fn older_entrance_waits_seven_days_unless_confirmed_by_old_second_factor() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let old = world.all(&world.alice).await.remove(0);
    let t10 =
        DateTime::from_timestamp_micros((Utc::now() + TimeDelta::days(10)).timestamp_micros())
            .unwrap();

    let fresh = world
        .store
        .add_contact(alice, &email("thief"), t10)
        .await
        .unwrap();
    world
        .store
        .confirm_contact(alice, fresh.id, &Occasion::at(t10))
        .await
        .unwrap();

    // Fresh remaining entrance -> removal of old email is deferred by 7 days.
    let outcome = world
        .store
        .remove_contact(alice, old.id, RemovalProof::default(), &Occasion::at(t10))
        .await
        .unwrap();
    let RemovalOutcome::Scheduled { leaves_at } = outcome else {
        panic!("expected scheduled removal, got {outcome:?}");
    };
    assert_eq!(leaves_at, t10 + OLDER_WINS_GRACE);

    // Repeating the removal returns the existing deadline idempotently.
    let again = world
        .store
        .remove_contact(
            alice,
            old.id,
            RemovalProof::default(),
            &Occasion::at(t10 + TimeDelta::hours(1)),
        )
        .await
        .unwrap();
    assert_eq!(again, RemovalOutcome::Scheduled { leaves_at });

    // While the old email is scheduled to leave, it cannot be made primary, and the fresh one is
    // the sole non-leaving way in.
    assert!(matches!(
        world.store.make_primary(alice, old.id).await,
        Err(AuthError::Conflict(_))
    ));
    let last = world
        .store
        .remove_contact(alice, fresh.id, RemovalProof::default(), &Occasion::at(t10))
        .await;
    assert!(matches!(last, Err(AuthError::LastAuthMethodGuard)));

    // Owner cancels the scheduled removal.
    world
        .store
        .cancel_contact_removal(alice, old.id)
        .await
        .unwrap();
    let not_scheduled = world.store.cancel_contact_removal(alice, old.id).await;
    assert!(matches!(not_scheduled, Err(AuthError::NotFound(_))));

    // Fresh TOTP (activated at t10) cannot bypass the 7-day rule.
    let pending = enroll_totp(alice, 1, t10);
    world
        .store
        .stage_pending_totp(pending.clone())
        .await
        .unwrap();
    world
        .store
        .confirm_pending_totp(alice, pending.enrollment_id, 1, &Occasion::at(t10))
        .await
        .unwrap();
    let with_totp = RemovalProof {
        totp: true,
        passkey: false,
    };
    let still_deferred = world
        .store
        .remove_contact(alice, old.id, with_totp, &Occasion::at(t10))
        .await
        .unwrap();
    assert!(matches!(still_deferred, RemovalOutcome::Scheduled { .. }));

    // Once that TOTP is at least 7 days old (even if another fresh email is added today),
    // confirming with TOTP removes immediately.
    world
        .store
        .cancel_contact_removal(alice, old.id)
        .await
        .unwrap();
    let t18 = t10 + TimeDelta::days(8);
    let newer_fresh = world
        .store
        .add_contact(alice, &email("newer"), t18)
        .await
        .unwrap();
    world
        .store
        .confirm_contact(alice, newer_fresh.id, &Occasion::at(t18))
        .await
        .unwrap();
    // Removing `fresh` (now 8 days old) WITHOUT mature 2FA is STILL deferred, even though `old`
    // (18 days old) remains — older entrances require mature 2FA for immediate removal.
    assert!(matches!(
        world
            .store
            .remove_contact(alice, fresh.id, RemovalProof::default(), &Occasion::at(t18))
            .await
            .unwrap(),
        RemovalOutcome::Scheduled { .. }
    ));
    world
        .store
        .cancel_contact_removal(alice, fresh.id)
        .await
        .unwrap();
    // With mature TOTP (8 days old at t18), both `fresh` and `old` can be removed immediately!
    assert_eq!(
        world
            .store
            .remove_contact(alice, fresh.id, with_totp, &Occasion::at(t18))
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    let immediate = world
        .store
        .remove_contact(alice, old.id, with_totp, &Occasion::at(t18))
        .await
        .unwrap();
    assert_eq!(immediate, RemovalOutcome::Removed);
    assert_eq!(world.listed(&world.alice).await, ["newer*"]);
}

#[tokio::test]
async fn passkey_confirmation_needs_every_active_passkey_to_be_old() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let t0 = Utc::now();
    let old_email = world.all(&world.alice).await.remove(0);

    let old_key = passkey_at(alice, "old-key", t0);
    world
        .store
        .add_passkey(old_key, &Occasion::at(t0))
        .await
        .unwrap();

    let t10 = t0 + TimeDelta::days(10);
    let fresh_email = world
        .store
        .add_contact(alice, &email("thief"), t10)
        .await
        .unwrap();
    world
        .store
        .confirm_contact(alice, fresh_email.id, &Occasion::at(t10))
        .await
        .unwrap();
    let fresh_key = passkey_at(alice, "fresh-key", t10);
    let fresh_key_id = fresh_key.id;
    world
        .store
        .add_passkey(fresh_key, &Occasion::at(t10))
        .await
        .unwrap();

    let with_passkey = RemovalProof {
        totp: false,
        passkey: true,
    };
    // Because one active passkey is fresh, passkey AMR cannot bypass the 7-day cooling-off period.
    let deferred = world
        .store
        .remove_contact(alice, old_email.id, with_passkey, &Occasion::at(t10))
        .await
        .unwrap();
    assert!(matches!(deferred, RemovalOutcome::Scheduled { .. }));

    // Revoke the fresh passkey and cancel the scheduled removal -> now every active passkey is old.
    world
        .store
        .cancel_contact_removal(alice, old_email.id)
        .await
        .unwrap();
    run(
        &world.database.superuser().await,
        format!("UPDATE auth_reader.passkey SET revoked_at = now() WHERE id = '{fresh_key_id}'"),
    )
    .await;
    let immediate = world
        .store
        .remove_contact(alice, old_email.id, with_passkey, &Occasion::at(t10))
        .await
        .unwrap();
    assert_eq!(immediate, RemovalOutcome::Removed);
}

#[tokio::test]
async fn finish_leaving_entrances_completes_due_removals_and_keeps_last_entrance() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let old = world.all(&world.alice).await.remove(0);
    let t10 =
        DateTime::from_timestamp_micros((Utc::now() + TimeDelta::days(10)).timestamp_micros())
            .unwrap();
    let fresh = world
        .store
        .add_contact(alice, &email("fresh"), t10)
        .await
        .unwrap();
    world
        .store
        .confirm_contact(alice, fresh.id, &Occasion::at(t10))
        .await
        .unwrap();

    let RemovalOutcome::Scheduled { leaves_at } = world
        .store
        .remove_contact(alice, old.id, RemovalProof::default(), &Occasion::at(t10))
        .await
        .unwrap()
    else {
        panic!("expected scheduled removal");
    };

    // Put a pending one-time code for Alice so we verify it is cleared on completion.
    world
        .store
        .put_code(
            OneTimeCode {
                id_hash: "due-code-hash".to_owned(),
                tenant_id: world.organization,
                person_id: Some(alice),
                channel: CodeChannel::Email,
                purpose: CodePurpose::AccountRecovery,
                claim: None,
                target_hash: "target".to_owned(),
                code_hash: "code".to_owned(),
                attempts_left: CODE_ATTEMPTS,
                expires_at: leaves_at + TimeDelta::minutes(10),
            },
            t10,
        )
        .await
        .unwrap();

    // 1 second before deadline: nothing finishes.
    assert_eq!(
        world
            .store
            .finish_leaving_entrances(leaves_at - TimeDelta::seconds(1))
            .await
            .unwrap(),
        0
    );
    assert_eq!(world.all(&world.alice).await.len(), 2);

    // At deadline: old email is removed, fresh becomes primary, pending code is cleared.
    assert_eq!(
        world
            .store
            .finish_leaving_entrances(leaves_at)
            .await
            .unwrap(),
        1
    );
    assert_eq!(world.listed(&world.alice).await, ["fresh*"]);
    assert!(
        world
            .store
            .try_code(
                "due-code-hash",
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                leaves_at,
            )
            .await
            .unwrap()
            .is_none(),
        "pending codes must be cleared when a leaving entrance is removed"
    );

    // Rescue invariant: if the sole remaining entrance somehow has `leaves_at <= now`,
    // `finish_leaving_entrances` clears `leaves_at` instead of locking the person out.
    run(
        &world.database.superuser().await,
        format!(
            "UPDATE auth_reader.contact SET leaves_at = '{}' WHERE id = '{}'",
            leaves_at.to_rfc3339(),
            fresh.id
        ),
    )
    .await;
    assert_eq!(
        world
            .store
            .finish_leaving_entrances(leaves_at + TimeDelta::seconds(1))
            .await
            .unwrap(),
        0
    );
    let surviving = world.all(&world.alice).await;
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0].leaves_at, None);

    // Finalizing the due contact removal wrote a System audit entry to Alice's organization.
    let entries = world
        .store
        .read_audit(
            world.organization,
            AuditQuery::new(AuditAbout::Everything, 50),
        )
        .await
        .unwrap();
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.contact_removed"
                && e.actor_kind == "system"
                && e.target_id == Some(alice)
        }),
        "expected system auth.contact_removed in audit_log: {entries:?}"
    );
}

/// >50 leaving/merged/erased people with past `leaves_at` must
/// NEVER starve active people in `finish_leaving_entrances`.
#[tokio::test]
async fn finish_leaving_entrances_ignores_inactive_people_and_does_not_starve_active_ones() {
    let world = World::start().await;
    let alice = world.alice.person_id;
    let old = world.all(&world.alice).await.remove(0);
    let t10 =
        DateTime::from_timestamp_micros((Utc::now() + TimeDelta::days(10)).timestamp_micros())
            .unwrap();
    let fresh = world
        .store
        .add_contact(alice, &email("fresh-starve"), t10)
        .await
        .unwrap();
    world
        .store
        .confirm_contact(alice, fresh.id, &Occasion::at(t10))
        .await
        .unwrap();
    let RemovalOutcome::Scheduled { leaves_at } = world
        .store
        .remove_contact(alice, old.id, RemovalProof::default(), &Occasion::at(t10))
        .await
        .unwrap()
    else {
        panic!("expected scheduled removal");
    };

    // Insert 55 `erased`/`merged`/`leaving` people with UUIDs smaller than Alice's (ordered FIRST
    // in `ORDER BY person_id LIMIT 50`) and due `contact.leaves_at`!
    let superuser = world.database.superuser().await;
    let mut sql = String::new();
    for i in 1_u128..=55 {
        let pid = Uuid::from_u128(i);
        let status = match i % 3 {
            0 => "leaving",
            1 => "merged",
            _ => "erased",
        };
        let merged_into = if status == "merged" {
            format!("'{alice}'")
        } else {
            "NULL".to_owned()
        };
        let due = (leaves_at - TimeDelta::hours(1)).to_rfc3339();
        sql.push_str(&format!(
            "INSERT INTO auth_reader.person (id, status, merged_into) VALUES ('{pid}', '{status}', {merged_into});
             INSERT INTO auth_reader.contact (id, person_id, kind, entered, value_key, verified_at, leaves_at)
             VALUES (uuidv7(), '{pid}', 'email', 'dead-{i}@example.org', 'dead-{i}@example.org', now(), '{due}');"
        ));
    }
    run(&superuser, sql).await;

    // Despite 55 due rows for inactive people with smaller UUIDs, Alice's due removal MUST finish
    // in a single pass!
    assert_eq!(
        world
            .store
            .finish_leaving_entrances(leaves_at)
            .await
            .unwrap(),
        1
    );
    assert_eq!(world.listed(&world.alice).await, ["fresh-starve*"]);
}
