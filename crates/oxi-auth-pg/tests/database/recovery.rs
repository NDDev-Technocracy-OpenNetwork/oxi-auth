//! Getting an account back: what ends, who has to confirm it, and whom an employee may not help.

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditActor, AuditQuery, AuditRecord};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::contact::{Contact, ContactKind, DefaultCountry, Phone};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::{EmailOtpPurpose, PasskeyRecord, generate_email_otp};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time::{
    self, CODE_ATTEMPTS, CodeChannel, CodePurpose, OneTimeCode, hash_code_id,
};
use oxi_auth_core::people::{Member, NewMembership};
use oxi_auth_core::ports::{
    AuditStore, ByServer, ContactStore, CredentialStore, FactorStore, LetterStore, MembershipStore,
    OneTimeStore, PeopleStore, RecoveryStore, SessionStore,
};
use oxi_auth_core::recovery::{
    ContactReplacement, Helper, RecentAddition, RecoveryOrigin, RecoveryPass, RemovalOutcome,
    RemovalProof,
};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::secret::SealingKeyRing;
use oxi_auth_core::session::NewSession;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use uuid::Uuid;

use super::support::{Database, Target, email, member, tenant};
use crate::PgAuthStore;
use crate::store::{add_member, replace_contact, reset_password};

struct World {
    store: PgAuthStore,
    acme: Uuid,
    theatre: Uuid,
    /// Takes part in the workspace only.
    alice: Member,
    employee: Uuid,
    now: DateTime<Utc>,
    _database: Database,
}

fn hash(text: &str) -> SecretString {
    SecretString::new(text)
}

fn as_member(tenant_id: Uuid) -> NewMembership {
    NewMembership {
        tenant_id,
        requires_second_factor: false,
        role: None,
    }
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let (acme, theatre) = (tenant(&store).await, tenant(&store).await);
        Self {
            alice: member(&store, acme, "alice").await,
            employee: member(&store, acme, "employee").await.person_id,
            store,
            acme,
            theatre,
            now: Utc::now(),
            _database: database,
        }
    }

    fn occasion(&self) -> Occasion {
        Occasion::at(self.now)
    }

    async fn join_theatre(&self) -> Member {
        let store = &self.store;
        store
            .add_member(self.alice.person_id, as_member(self.theatre), self.now)
            .await
            .unwrap()
    }

    async fn alice_contact_id(&self) -> Uuid {
        self.store
            .contacts_of(self.alice.person_id)
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.verified_at.is_some())
            .unwrap()
            .id
    }

    async fn pass(&self, confirmed_by: Option<Uuid>) -> String {
        let contact_id = self.alice_contact_id().await;
        self.pass_from(
            confirmed_by,
            RecoveryOrigin::OwnContact { contact_id },
            self.now,
        )
        .await
    }

    async fn pass_from(
        &self,
        confirmed_by: Option<Uuid>,
        origin: RecoveryOrigin,
        at: DateTime<Utc>,
    ) -> String {
        let pass = RecoveryPass::new(self.acme, self.alice.person_id, origin, confirmed_by, at);
        let token = pass.token().to_owned();
        one_time::put(&self.store, pass, at).await.unwrap();
        token
    }

    async fn reset(&self, token: &str, new: &str) -> AuthResult<Uuid> {
        let occasion = self.occasion();
        self.store
            .reset_password(token, hash(new), false, &occasion)
            .await
    }

    async fn stored_hash(&self) -> Option<String> {
        let subject = self
            .store
            .find_for_password(self.acme, &email("alice"))
            .await;
        let password = subject.unwrap().and_then(|subject| subject.password);
        password.map(|password| password.hash.expose_secret().to_owned())
    }

    /// Sign in the way every room does it, with the member as they are now.
    async fn sign_in(&self, tenant_id: Uuid) -> AuthResult<Uuid> {
        let member = self
            .store
            .find_member(tenant_id, self.alice.person_id)
            .await?
            .unwrap();
        self.open(&member).await
    }

    async fn open(&self, member: &Member) -> AuthResult<Uuid> {
        let site = "https://a.example".to_owned();
        let refresh = RefreshRow::open(Uuid::now_v7(), site, &OsEntropy, self.now)?;
        let id = refresh.stored().session_id;
        let session = NewSession {
            tenant_id: member.tenant_id,
            place_id: member.tenant_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            now: self.now,
            idle_ttl: chrono::TimeDelta::days(7),
            lifetime: chrono::TimeDelta::days(30),
        };
        self.store.open_session(session).await?;
        Ok(id)
    }

    async fn alive(&self, tenant_id: Uuid, session: Uuid) -> bool {
        let live = self.store.check_session(tenant_id, session, self.now).await;
        live.unwrap().is_some()
    }

    async fn journal(&self, tenant_id: Uuid) -> Vec<AuditRecord> {
        let page = AuditQuery::new(AuditAbout::Everything, 100);
        self.store.read_audit(tenant_id, page).await.unwrap()
    }

    /// The employee replaces the only address of Alice.
    async fn replacement(&self, new: &Contact) -> ContactReplacement {
        let contacts = self.store.contacts_of(self.alice.person_id).await.unwrap();
        let lost = contacts.iter().find(|contact| contact.is_primary).unwrap();
        let helper = Helper::Employee {
            tenant_id: self.acme,
            person_id: self.employee,
        };
        let mut replacement = ContactReplacement::new(self.alice.person_id, lost.id, new, helper);
        replacement.proved_by_code = true;
        replacement
    }

    async fn replace(&self, replacement: &ContactReplacement) -> AuthResult<Uuid> {
        let occasion = self.occasion();
        self.store.replace_contact(replacement, &occasion).await
    }

    async fn signs_in_with(&self, contact: &Contact) -> bool {
        let found = self.store.find_for_password(self.acme, contact).await;
        found.unwrap().is_some()
    }
}

#[tokio::test]
async fn a_token_gives_one_new_password_and_ends_every_session() {
    let world = World::start().await;
    let theatre = world.join_theatre().await;
    let here = world.sign_in(world.acme).await.unwrap();
    let there = world.open(&theatre).await.unwrap();
    let token = world.pass(None).await;

    let wrong = world.reset("rec_wrong", "new").await;
    assert!(matches!(wrong, Err(AuthError::InvalidRecoveryToken)));
    assert!(world.alive(world.acme, here).await);

    let person = world.reset(&token, "new").await.unwrap();
    assert_eq!(person, world.alice.person_id);
    assert_eq!(world.stored_hash().await.as_deref(), Some("new"));
    assert!(!world.alive(world.acme, here).await);
    assert!(!world.alive(world.theatre, there).await);

    let again = world.reset(&token, "newer").await;
    assert!(matches!(again, Err(AuthError::InvalidRecoveryToken)));
    assert_eq!(world.stored_hash().await.as_deref(), Some("new"));
    for tenant in [world.acme, world.theatre] {
        assert!(world.sign_in(tenant).await.is_ok(), "nobody asked to wait");
    }
}

#[tokio::test]
async fn a_token_expires_and_comes_back_with_an_undone_change() {
    let world = World::start().await;
    let token = world.pass(None).await;
    let mut tx = world.store.db().identity_write().await.unwrap();
    reset_password(&mut tx, &token, &hash("undone"), false, &world.occasion())
        .await
        .unwrap();
    drop(tx);
    assert_eq!(world.stored_hash().await, None);

    let late = Occasion::at(world.now + chrono::TimeDelta::minutes(10));
    let late = world
        .store
        .reset_password(&token, hash("late"), false, &late)
        .await;
    assert!(matches!(late, Err(AuthError::InvalidRecoveryToken)));
    world.reset(&token, "new").await.unwrap();
}

#[tokio::test]
async fn two_requests_with_one_token_set_one_password() {
    let world = World::start().await;
    let token = world.pass(None).await;
    let (one, two) = tokio::join!(world.reset(&token, "one"), world.reset(&token, "two"));
    assert!(one.is_ok() != two.is_ok(), "{one:?} {two:?}");
    let winner = if one.is_ok() { "one" } else { "two" };
    assert_eq!(world.stored_hash().await.as_deref(), Some(winner));
}

/// The sign-in has checked the old password, and the new one is set before the session opens.
#[tokio::test]
async fn a_sign_in_with_the_old_password_does_not_outlive_the_reset() {
    let world = World::start().await;
    let before = world
        .store
        .find_member(world.acme, world.alice.person_id)
        .await
        .unwrap()
        .unwrap();
    let token = world.pass(None).await;
    let (reset, session) = tokio::join!(world.reset(&token, "new"), world.open(&before));
    reset.unwrap();
    if let Ok(session) = session {
        assert!(!world.alive(world.acme, session).await);
    }
    let late = world.open(&before).await;
    assert!(matches!(late, Err(AuthError::InvalidSession)), "{late:?}");
}

#[tokio::test]
async fn an_organization_that_asks_for_it_waits_and_the_others_do_not() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice.person_id);
    world.join_theatre().await;
    store.ask_for_confirmation(world.acme, true).await.unwrap();
    world.reset(&world.pass(None).await, "new").await.unwrap();

    let refused = world.sign_in(world.acme).await;
    assert!(matches!(refused, Err(AuthError::RecoveryPending)));
    world.sign_in(world.theatre).await.unwrap();

    // Turning the setting off says nothing about this person.
    store.ask_for_confirmation(world.acme, false).await.unwrap();
    assert!(world.sign_in(world.acme).await.is_err());

    let confirm = |tenant: Uuid, person: Uuid| {
        store.confirm_recovery(tenant, alice, AuditActor::Person { person }, world.now)
    };
    let own = confirm(world.acme, alice).await;
    assert!(matches!(own, Err(AuthError::AccessDenied(_))), "{own:?}");
    let foreign = confirm(world.theatre, world.employee).await;
    assert!(matches!(foreign, Err(AuthError::NotFound(_))));
    assert!(world.sign_in(world.acme).await.is_err());

    confirm(world.acme, world.employee).await.unwrap();
    world.sign_in(world.acme).await.unwrap();
    let again = confirm(world.acme, world.employee).await;
    assert!(matches!(again, Err(AuthError::NotFound(_))));

    let journal = world.journal(world.acme).await;
    let confirmed = &journal[0];
    assert_eq!(confirmed.action, "auth.recovery_confirmed");
    assert_eq!(confirmed.actor_id, Some(world.employee));
    assert_eq!(confirmed.target_id, Some(alice));
}

#[tokio::test]
async fn the_wait_survives_a_new_reset_and_ends_with_the_membership() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice.person_id);
    store.ask_for_confirmation(world.acme, true).await.unwrap();
    world.reset(&world.pass(None).await, "new").await.unwrap();
    store.ask_for_confirmation(world.acme, false).await.unwrap();
    world.reset(&world.pass(None).await, "newer").await.unwrap();
    assert!(world.sign_in(world.acme).await.is_err());

    // Whoever takes the person back has decided anew.
    store
        .end_member(ByServer, world.acme, world.alice.membership_id, world.now)
        .await
        .unwrap();
    store
        .add_member(alice, as_member(world.acme), world.now)
        .await
        .unwrap();
    world.sign_in(world.acme).await.unwrap();
}

#[tokio::test]
async fn an_organization_the_person_has_left_neither_waits_nor_hears_of_it() {
    let world = World::start().await;
    let store = &world.store;
    let theatre = world.join_theatre().await;
    store
        .ask_for_confirmation(world.theatre, true)
        .await
        .unwrap();
    store
        .end_member(ByServer, world.theatre, theatre.membership_id, world.now)
        .await
        .unwrap();
    world.reset(&world.pass(None).await, "new").await.unwrap();
    assert!(world.journal(world.theatre).await.is_empty());
    let mut left = store.db().identity_read().await.unwrap();
    let waits: bool = sqlx::query_scalar(
        "SELECT recovery_pending_since IS NOT NULL FROM membership WHERE id = $1",
    )
    .bind(theatre.membership_id)
    .fetch_one(left.conn())
    .await
    .unwrap();
    assert!(!waits);
}

/// Somebody above all organizations has made sure who it is, so nobody waits.
#[tokio::test]
async fn a_password_from_the_server_works_at_once() {
    let world = World::start().await;
    let store = &world.store;
    store.ask_for_confirmation(world.acme, true).await.unwrap();
    let old = world.sign_in(world.acme).await.unwrap();
    store
        .renew_password(
            world.alice.person_id,
            hash("new"),
            AuditActor::System,
            &world.occasion(),
        )
        .await
        .unwrap();
    assert!(!world.alive(world.acme, old).await);
    world.sign_in(world.acme).await.unwrap();
}

#[tokio::test]
async fn an_employee_puts_a_new_address_in_place_of_the_lost_one() {
    let world = World::start().await;
    let (old, new) = (email("alice"), email("new"));
    let session = world.sign_in(world.acme).await.unwrap();
    let mut replacement = world.replacement(&new).await;

    replacement.proved_by_code = false;
    let unproved = world.replace(&replacement).await;
    assert!(matches!(unproved, Err(AuthError::AddressNotProved)));
    assert!(world.alive(world.acme, session).await);
    assert!(world.signs_in_with(&old).await);

    replacement.proved_by_code = true;
    world.replace(&replacement).await.unwrap();
    assert!(!world.alive(world.acme, session).await);
    assert!(!world.signs_in_with(&old).await);
    assert!(world.signs_in_with(&new).await);
    let contacts = world.store.contacts_of(world.alice.person_id).await;
    let contacts = contacts.unwrap();
    assert_eq!(contacts.len(), 1);
    assert!(contacts[0].is_primary);

    let letters = world.store.take_letters(world.now, 10).await.unwrap();
    let warned = letters
        .iter()
        .filter(|letter| letter.recipient.key() == old.key());
    assert_eq!(warned.count(), 2, "one address came, another one went");

    let journal = world.journal(world.acme).await;
    assert_eq!(journal[0].action, "auth.contact_replaced");
    assert_eq!(journal[0].actor_id, Some(world.employee));
    assert_eq!(journal[0].details["proved_by_code"], true);
}

/// Letters went to the lost address. They go to the new one now, not to the oldest of the others.
#[tokio::test]
async fn the_new_address_takes_the_place_of_the_main_one() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice.person_id);
    let other = store.add_contact(alice, &email("other"), world.now).await;
    store
        .confirm_contact(alice, other.unwrap().id, &world.occasion())
        .await
        .unwrap();
    let replacement = world.replacement(&email("new")).await;
    world.replace(&replacement).await.unwrap();
    let contacts = store.contacts_of(alice).await.unwrap();
    let main: Vec<_> = contacts.iter().filter(|stored| stored.is_primary).collect();
    assert_eq!((contacts.len(), main.len()), (2, 1));
    assert_eq!(main[0].contact.key(), email("new").key());
}

#[tokio::test]
async fn a_phone_number_is_replaced_and_the_journal_says_that_nothing_proved_it() {
    let world = World::start().await;
    let country: DefaultCountry = "KZ".parse().unwrap();
    let phone: Contact = Phone::parse("+12025550101", country).unwrap().into();
    let mut replacement = world.replacement(&phone).await;
    replacement.proved_by_code = false;
    world.replace(&replacement).await.unwrap();
    assert!(world.signs_in_with(&phone).await);
    let journal = world.journal(world.acme).await;
    assert_eq!(journal[0].details["proved_by_code"], false);
}

/// Rule 8: an account that opens another organization is not theirs to change.
#[tokio::test]
async fn an_employee_does_not_help_somebody_of_another_organization() {
    let world = World::start().await;
    let store = &world.store;
    let new = email("new");
    let theatre = world.join_theatre().await;
    let replacement = world.replacement(&new).await;
    let refused = world.replace(&replacement).await;
    assert!(matches!(refused, Err(AuthError::TakesPartElsewhere)));

    store
        .suspend_member(ByServer, world.theatre, theatre.membership_id, world.now)
        .await
        .unwrap();
    let suspended = world.replace(&replacement).await;
    assert!(matches!(suspended, Err(AuthError::TakesPartElsewhere)));
    assert!(world.signs_in_with(&email("alice")).await);
    assert!(store.take_letters(world.now, 10).await.unwrap().is_empty());

    // An employee of the theatre does not get to somebody of the workspace either.
    let mut foreign = replacement.clone();
    foreign.helper = Helper::Employee {
        tenant_id: tenant(store).await,
        person_id: world.employee,
    };
    let foreign = world.replace(&foreign).await;
    assert!(
        matches!(foreign, Err(AuthError::NotFound(_))),
        "{foreign:?}"
    );

    store
        .resume_member(ByServer, world.theatre, theatre.membership_id, world.now)
        .await
        .unwrap();
    let above = ContactReplacement::new(
        world.alice.person_id,
        replacement.lost,
        &email("above"),
        Helper::Above(AuditActor::System),
    );
    world.replace(&above).await.unwrap();
    assert!(world.signs_in_with(&email("above")).await);
}

#[tokio::test]
async fn a_membership_that_has_ended_does_not_stop_the_help_and_learns_nothing() {
    let world = World::start().await;
    let theatre = world.join_theatre().await;
    world
        .store
        .end_member(ByServer, world.theatre, theatre.membership_id, world.now)
        .await
        .unwrap();
    let replacement = world.replacement(&email("new")).await;
    world.replace(&replacement).await.unwrap();
    assert!(world.journal(world.theatre).await.is_empty());
}

#[tokio::test]
async fn nobody_helps_themselves_and_a_taken_address_stays_with_its_owner() {
    let world = World::start().await;
    let mut own = world.replacement(&email("new")).await;
    own.helper = Helper::Employee {
        tenant_id: world.acme,
        person_id: world.alice.person_id,
    };
    let own = world.replace(&own).await;
    assert!(matches!(own, Err(AuthError::AccessDenied(_))), "{own:?}");
    let taken = world.replacement(&email("employee")).await;
    let taken = world.replace(&taken).await;
    assert!(matches!(taken, Err(AuthError::ContactTaken)), "{taken:?}");
    assert!(world.signs_in_with(&email("alice")).await);
}

/// The theatre lets the person in while the employee of the workspace replaces the address.
#[tokio::test]
async fn joining_another_organization_and_the_help_do_not_miss_each_other() {
    let world = World::start().await;
    let session = world.sign_in(world.acme).await.unwrap();
    let replacement = world.replacement(&email("new")).await;
    let alice = world.alice.person_id;

    let mut joining = world.store.db().identity_write().await.unwrap();
    add_member(&mut joining, alice, as_member(world.theatre), world.now)
        .await
        .unwrap();
    let (replaced, ()) = tokio::join!(world.replace(&replacement), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        joining.commit().await.unwrap();
    });
    assert!(
        matches!(replaced, Err(AuthError::TakesPartElsewhere)),
        "{replaced:?}"
    );
    assert!(world.signs_in_with(&email("alice")).await);
    assert!(world.alive(world.acme, session).await);
}

#[tokio::test]
async fn the_help_of_a_project_follows_its_transaction() {
    let world = World::start().await;
    let replacement = world.replacement(&email("new")).await;
    let mut tx = world.store.db().identity_write().await.unwrap();
    replace_contact(&mut tx, &replacement, &world.occasion())
        .await
        .unwrap();
    drop(tx);
    assert!(world.signs_in_with(&email("alice")).await);
    let letters = world.store.take_letters(world.now, 10).await.unwrap();
    assert!(letters.is_empty());
}

fn totp_enrollment(person_id: Uuid, version: u64, now: DateTime<Utc>) -> PendingTotpEnrollment {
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

fn passkey_record(person_id: Uuid, id: &str, created_at: DateTime<Utc>) -> PasskeyRecord {
    PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: "example.org".to_owned(),
        credential_id: id.to_owned(),
        credential_json: serde_json::json!({ "id": id }),
        sign_count: 0,
        backup_eligible: true,
        backup_state: true,
        label: id.to_owned(),
        created_at,
        last_used_at: None,
        revoked_at: None,
    }
}

#[tokio::test]
async fn recovery_cleanup_wipes_thief_additions_keeps_old_mfa_and_cancels_leaving() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let t0 = world.now;
    let owner_contact = store.contacts_of(alice).await.unwrap().remove(0);

    // Owner enrolls old TOTP and old passkey at t0.
    let old_totp = totp_enrollment(alice, 1, t0);
    store.stage_pending_totp(old_totp.clone()).await.unwrap();
    store
        .confirm_pending_totp(alice, old_totp.enrollment_id, 1, &Occasion::at(t0))
        .await
        .unwrap();
    let old_key = passkey_record(alice, "owner-key", t0);
    let old_key_id = old_key.id;
    store.add_passkey(old_key, &Occasion::at(t0)).await.unwrap();

    // At t0 + 10d, thief adds fresh email (and makes it primary), links GitHub, adds a fresh
    // passkey, stages pending TOTP, and schedules owner's address to leave.
    let t10 = t0 + TimeDelta::days(10);
    let thief_email = email("thief");
    let thief_contact = store.add_contact(alice, &thief_email, t10).await.unwrap();
    store
        .confirm_contact(alice, thief_contact.id, &Occasion::at(t10))
        .await
        .unwrap();
    store.make_primary(alice, thief_contact.id).await.unwrap();
    store
        .link_external(
            PersonHere {
                person_id: alice,
                tenant_id: world.acme,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GitHub,
                issuer: "https://github.com".to_owned(),
                subject: "thief-gh".to_owned(),
            },
            &Occasion::at(t10),
        )
        .await
        .unwrap();
    let thief_key = passkey_record(alice, "thief-key", t10);
    let thief_key_id = thief_key.id;
    store
        .add_passkey(thief_key, &Occasion::at(t10))
        .await
        .unwrap();
    let thief_pending = totp_enrollment(alice, 2, t10);
    let thief_pending_id = thief_pending.enrollment_id;
    store.stage_pending_totp(thief_pending).await.unwrap();
    assert!(matches!(
        store
            .remove_contact(
                alice,
                owner_contact.id,
                RemovalProof::default(),
                &Occasion::at(t10),
            )
            .await
            .unwrap(),
        RemovalOutcome::Scheduled { .. }
    ));

    // Owner checks recent additions via owner_contact: thief's items appear, old TOTP/key do not.
    let origin = RecoveryOrigin::OwnContact {
        contact_id: owner_contact.id,
    };
    let recent = store.recent_additions(alice, origin, t10).await.unwrap();
    assert_eq!(recent.len(), 3, "{recent:?}");
    assert!(recent.iter().any(|item| matches!(
        item,
        RecentAddition::Contact { contact_kind: ContactKind::Email, masked, .. }
            if masked == &thief_email.masked()
    )));
    assert!(recent.iter().any(|item| matches!(
        item,
        RecentAddition::ExternalAccount { provider, .. } if provider == "GitHub"
    )));
    assert!(
        recent
            .iter()
            .any(|item| matches!(item, RecentAddition::Passkey { .. }))
    );
    assert!(
        !recent
            .iter()
            .any(|item| matches!(item, RecentAddition::Totp { .. })),
        "old TOTP must never be offered for removal"
    );

    // Owner resets password with remove_recent: true.
    let token = world.pass_from(None, origin, t10).await;
    store
        .reset_password(&token, hash("recovered"), true, &Occasion::at(t10))
        .await
        .unwrap();

    // Thief's email is gone; owner's email is primary again and no longer leaving.
    let contacts = store.contacts_of(alice).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].id, owner_contact.id);
    assert!(contacts[0].is_primary);
    assert_eq!(contacts[0].leaves_at, None);

    // Thief's passkey is revoked; owner's old passkey and old TOTP stay active; pending TOTP gone.
    let keys = store.list_passkeys(alice).await.unwrap();
    assert!(
        keys.iter()
            .any(|k| k.id == old_key_id && k.revoked_at.is_none())
    );
    assert!(
        !keys.iter().any(|k| k.id == thief_key_id),
        "revoked passkey must not be listed as active"
    );
    assert!(store.get_active_totp(alice).await.unwrap().is_some());
    assert!(
        store
            .get_pending_totp(alice, thief_pending_id, t10)
            .await
            .unwrap()
            .is_none()
    );

    // Every removal performed inside `remove_recent_additions` must be audited in the same tx.
    let journal = world.journal(world.acme).await;
    assert!(
        journal
            .iter()
            .any(|e| e.action == "auth.contact_removed" && e.target_id == Some(alice)),
        "expected auth.contact_removed in journal: {journal:?}"
    );
    assert!(
        journal
            .iter()
            .any(|e| e.action == "auth.external_identity_unlinked"
                && e.target_id == Some(alice)
                && e.details["provider"] == "github"),
        "expected auth.external_identity_unlinked(github) in journal: {journal:?}"
    );
    assert!(
        journal
            .iter()
            .any(|e| e.action == "auth.second_factor_removed"
                && e.target_id == Some(alice)
                && e.details["factor"] == "passkey"),
        "expected auth.second_factor_removed(passkey) in journal: {journal:?}"
    );
}

#[tokio::test]
async fn recovery_cleanup_removes_fresh_totp_but_thief_cannot_wipe_older_items() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let t0 = world.now;
    let owner_contact = store.contacts_of(alice).await.unwrap().remove(0);

    // At t0 + 1d, owner adds a backup email and enrolls TOTP.
    let t1 = t0 + TimeDelta::days(1);
    let backup = store
        .add_contact(alice, &email("backup"), t1)
        .await
        .unwrap();
    store
        .confirm_contact(alice, backup.id, &Occasion::at(t1))
        .await
        .unwrap();
    let totp = totp_enrollment(alice, 1, t1);
    store.stage_pending_totp(totp.clone()).await.unwrap();
    store
        .confirm_pending_totp(alice, totp.enrollment_id, 1, &Occasion::at(t1))
        .await
        .unwrap();

    // At t0 + 2d, thief adds thief@example.org and recovers via thief's address with remove_recent.
    let t2 = t0 + TimeDelta::days(2);
    let thief = store.add_contact(alice, &email("thief"), t2).await.unwrap();
    store
        .confirm_contact(alice, thief.id, &Occasion::at(t2))
        .await
        .unwrap();
    let thief_origin = RecoveryOrigin::OwnContact {
        contact_id: thief.id,
    };
    assert!(
        store
            .recent_additions(alice, thief_origin, t2)
            .await
            .unwrap()
            .is_empty(),
        "nothing was added after thief's address"
    );
    let thief_token = world.pass_from(None, thief_origin, t2).await;
    store
        .reset_password(&thief_token, hash("thief-pw"), true, &Occasion::at(t2))
        .await
        .unwrap();
    assert_eq!(store.contacts_of(alice).await.unwrap().len(), 3);
    assert!(store.get_active_totp(alice).await.unwrap().is_some());

    // Now owner recovers via owner_contact (at t0) with remove_recent: fresh TOTP & contacts
    // added after t0 (and within 7 days) ARE removed.
    let owner_origin = RecoveryOrigin::OwnContact {
        contact_id: owner_contact.id,
    };
    let recent = store
        .recent_additions(alice, owner_origin, t2)
        .await
        .unwrap();
    assert!(
        recent
            .iter()
            .any(|item| matches!(item, RecentAddition::Totp { .. }))
    );
    let owner_token = world.pass_from(None, owner_origin, t2).await;
    store
        .reset_password(&owner_token, hash("owner-pw"), true, &Occasion::at(t2))
        .await
        .unwrap();
    assert_eq!(store.contacts_of(alice).await.unwrap().len(), 1);
    assert!(store.get_active_totp(alice).await.unwrap().is_none());
}

#[tokio::test]
async fn reset_password_refuses_when_origin_contact_was_removed_before_reset() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let t10 = world.now + TimeDelta::days(10);
    let thief = store
        .add_contact(alice, &email("thief"), t10)
        .await
        .unwrap();
    store
        .confirm_contact(alice, thief.id, &Occasion::at(t10))
        .await
        .unwrap();

    // Recovery token originated from thief's email.
    let origin = RecoveryOrigin::OwnContact {
        contact_id: thief.id,
    };
    let token = world.pass_from(None, origin, t10).await;

    // Owner immediately deletes thief's fresh address (owner's 10-day email remains).
    // Note: remove_contact also purges pending one-time values; insert a fresh token pointing
    // to the already-removed contact_id to test the inside-tx double-check directly too.
    assert_eq!(
        store
            .remove_contact(alice, thief.id, RemovalProof::default(), &Occasion::at(t10))
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    assert!(matches!(
        store
            .reset_password(&token, hash("thief-pw"), false, &Occasion::at(t10))
            .await,
        Err(AuthError::InvalidRecoveryToken)
    ));
    let race_token = world.pass_from(None, origin, t10).await;
    assert!(matches!(
        store
            .reset_password(&race_token, hash("thief-pw"), false, &Occasion::at(t10))
            .await,
        Err(AuthError::InvalidRecoveryToken)
    ));
    assert_eq!(world.stored_hash().await, None);
}

#[tokio::test]
async fn replace_contact_recovery_cleans_recent_additions_but_keeps_the_new_address() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let t10 = world.now + TimeDelta::days(10);

    let thief = store
        .add_contact(alice, &email("thief"), t10)
        .await
        .unwrap();
    store
        .confirm_contact(alice, thief.id, &Occasion::at(t10))
        .await
        .unwrap();

    let replacement = world.replacement(&email("new")).await;
    let new_id = store
        .replace_contact(&replacement, &Occasion::at(t10))
        .await
        .unwrap();

    let origin = RecoveryOrigin::ReplacedContact { contact_id: new_id };
    let recent = store.recent_additions(alice, origin, t10).await.unwrap();
    assert_eq!(recent.len(), 1, "{recent:?}");

    let token = world.pass_from(Some(world.acme), origin, t10).await;
    store
        .reset_password(&token, hash("recovered"), true, &Occasion::at(t10))
        .await
        .unwrap();

    let contacts = store.contacts_of(alice).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].id, new_id);
    assert!(contacts[0].is_primary);
}

#[tokio::test]
async fn block_person_and_set_password_clear_pending_one_time_records() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let employee = world.employee;

    let put_both = async |person_id: Uuid, tag: &str| {
        store
            .put_code(
                OneTimeCode {
                    id_hash: format!("code-{tag}"),
                    tenant_id: world.acme,
                    person_id: Some(person_id),
                    channel: CodeChannel::Email,
                    purpose: CodePurpose::AccountRecovery,
                    claim: None,
                    target_hash: "target".to_owned(),
                    code_hash: "hash".to_owned(),
                    attempts_left: CODE_ATTEMPTS,
                    expires_at: world.now + TimeDelta::minutes(10),
                },
                world.now,
            )
            .await
            .unwrap();
        let contact_id = store
            .contacts_of(person_id)
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.verified_at.is_some())
            .unwrap()
            .id;
        let pass = RecoveryPass::new(
            world.acme,
            person_id,
            RecoveryOrigin::OwnContact { contact_id },
            None,
            world.now,
        );
        let token = pass.token().to_owned();
        one_time::put(store, pass, world.now).await.unwrap();
        token
    };

    let alice_tok = put_both(alice, "alice").await;
    let emp_tok = put_both(employee, "emp").await;
    store.block_person(alice, world.now).await.unwrap();

    assert!(
        store
            .try_code(
                "code-alice",
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                world.now,
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        one_time::read::<_, RecoveryPass>(store, &alice_tok, world.now)
            .await
            .unwrap()
            .is_none()
    );
    // Employee's pending records are unaffected.
    assert!(
        one_time::read::<_, RecoveryPass>(store, &emp_tok, world.now)
            .await
            .unwrap()
            .is_some()
    );

    // Changing employee's password clears employee's pending records.
    store
        .set_password(employee, hash("new"), false, &world.occasion())
        .await
        .unwrap();
    assert!(
        store
            .try_code(
                "code-emp",
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                world.now,
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        one_time::read::<_, RecoveryPass>(store, &emp_tok, world.now)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn sign_out_block_and_contact_removal_cancel_one_time_state_in_the_same_transaction() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;
    let put_pending = async |tag: &str| {
        let (code, code_hash) =
            generate_email_otp(world.acme, "target", EmailOtpPurpose::AccountRecovery, b"s");
        let rec = OneTimeCode {
            id_hash: hash_code_id(tag),
            tenant_id: world.acme,
            person_id: Some(alice),
            channel: CodeChannel::Email,
            purpose: CodePurpose::AccountRecovery,
            claim: None,
            target_hash: "target".to_owned(),
            code_hash,
            attempts_left: CODE_ATTEMPTS,
            expires_at: world.now + chrono::TimeDelta::minutes(10),
        };
        store.put_code(rec, world.now).await.unwrap();
        let token = world.pass(None).await;
        (hash_code_id(tag), code, token)
    };
    let still_there = async |code_hash: &str, token: &str| -> (bool, bool) {
        let code = store
            .try_code(
                code_hash,
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                world.now,
            )
            .await
            .unwrap()
            .is_some();
        let pass = one_time::read::<_, RecoveryPass>(store, token, world.now)
            .await
            .unwrap()
            .is_some();
        (code, pass)
    };

    // Rollback of sign_out_everywhere keeps pending state intact (same transaction).
    let (code_h, _, tok) = put_pending("rollback").await;
    {
        let mut tx = store.db().identity_write().await.unwrap();
        crate::store::sign_out_everywhere(&mut tx, alice, world.now)
            .await
            .unwrap();
        drop(tx);
    }
    assert_eq!(still_there(&code_h, &tok).await, (true, true));

    // Committed sign_out_everywhere cancels both code and token.
    store.sign_out_everywhere(alice, world.now).await.unwrap();
    assert_eq!(still_there(&code_h, &tok).await, (false, false));

    // block_person also cancels both code and token.
    let (code_h, _, tok) = put_pending("block").await;
    store.block_person(alice, world.now).await.unwrap();
    assert_eq!(still_there(&code_h, &tok).await, (false, false));
    store.unblock_person(alice, world.now).await.unwrap();

    // Removing a fresh contact cancels both code and token immediately.
    let second = store
        .add_contact(alice, &email("second"), world.now)
        .await
        .unwrap();
    store
        .confirm_contact(alice, second.id, &world.occasion())
        .await
        .unwrap();
    let (code_h, _, tok) = put_pending("remove").await;
    let outcome = store
        .remove_contact(alice, second.id, RemovalProof::default(), &world.occasion())
        .await
        .unwrap();
    assert_eq!(outcome, RemovalOutcome::Removed);
    assert_eq!(still_there(&code_h, &tok).await, (false, false));
}

#[tokio::test]
async fn reset_password_refuses_when_the_recovery_contact_is_missing_or_unverified() {
    let world = World::start().await;
    let store = &world.store;
    let alice = world.alice.person_id;

    // Unverified contact cannot be used in a RecoveryPass.
    let unverified = store
        .add_contact(alice, &email("unverified"), world.now)
        .await
        .unwrap();
    let pass = RecoveryPass::new(
        world.acme,
        alice,
        RecoveryOrigin::OwnContact {
            contact_id: unverified.id,
        },
        None,
        world.now,
    );
    let token = pass.token().to_owned();
    one_time::put(store, pass, world.now).await.unwrap();
    let refused = world.reset(&token, "new").await;
    assert!(matches!(refused, Err(AuthError::InvalidRecoveryToken)));
    assert_eq!(world.stored_hash().await, None);

    // Non-existent contact id is also refused.
    let bogus = RecoveryPass::new(
        world.acme,
        alice,
        RecoveryOrigin::OwnContact {
            contact_id: Uuid::now_v7(),
        },
        None,
        world.now,
    );
    let token = bogus.token().to_owned();
    one_time::put(store, bogus, world.now).await.unwrap();
    let refused = world.reset(&token, "new").await;
    assert!(matches!(refused, Err(AuthError::InvalidRecoveryToken)));
    assert_eq!(world.stored_hash().await, None);
}

/// Replacing a primary contact with an already-verified address whose removal was scheduled
/// (`leaves_at IS NOT NULL`) must clear pending removals before removing the lost address and
/// promoting the replacement to primary, both when another fallback contact exists and when the
/// replacement is the only other contact.
#[tokio::test]
async fn replace_contact_succeeds_when_replacement_address_was_scheduled_to_leave() {
    for with_third_contact in [true, false] {
        let world = World::start().await;
        let (store, alice) = (&world.store, world.alice.person_id);
        let t0 = world.now;

        let backup_email = email("backup");
        let backup = store.add_contact(alice, &backup_email, t0).await.unwrap();
        store
            .confirm_contact(alice, backup.id, &Occasion::at(t0))
            .await
            .unwrap();
        if with_third_contact {
            let third = store.add_contact(alice, &email("third"), t0).await.unwrap();
            store
                .confirm_contact(alice, third.id, &Occasion::at(t0))
                .await
                .unwrap();
        }

        // After 10 days (> 7d), removing `backup` without an old second factor schedules `leaves_at`.
        let t10 = t0 + TimeDelta::days(10);
        let outcome = store
            .remove_contact(
                alice,
                backup.id,
                RemovalProof::default(),
                &Occasion::at(t10),
            )
            .await
            .unwrap();
        assert!(
            matches!(outcome, RemovalOutcome::Scheduled { .. }),
            "expected scheduled removal for aged backup contact: {outcome:?}"
        );

        let replacement = world.replacement(&backup_email).await;
        let promoted_id = store
            .replace_contact(&replacement, &Occasion::at(t10))
            .await
            .unwrap();
        assert_eq!(promoted_id, backup.id);

        let contacts = store.contacts_of(alice).await.unwrap();
        let promoted = contacts
            .iter()
            .find(|stored| stored.id == backup.id)
            .expect("replacement contact must stay on the person");
        assert!(promoted.is_primary, "replacement must become primary");
        assert_eq!(
            promoted.leaves_at, None,
            "replacement must no longer be scheduled to leave"
        );
        assert!(
            !world.signs_in_with(&email("alice")).await,
            "lost primary address must be removed"
        );
        assert!(world.signs_in_with(&backup_email).await);
    }
}
