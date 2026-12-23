//! Sign-in through an external provider: one transaction for whatever is missing.

use std::time::Duration;

use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::external::{
    ExternalAccount, ExternalProfile, ExternalSignIn, ExternalVisit, PersonHere,
};
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::NewPerson;
use oxi_auth_core::ports::{
    AuditStore, ByServer, CredentialStore, InvitationStore, LetterStore, MembershipStore,
    PeopleStore, PlaceStore,
};
use oxi_auth_core::recovery::{OLDER_WINS_GRACE, RemovalOutcome, RemovalProof};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use uuid::Uuid;

use super::support::*;
use crate::store::{sign_in_externally, unlink_external, unlink_external_by_id};
use crate::{PgAuthStore, TABLES};

const ISSUER: &str = "https://accounts.google.com";

fn account(subject: &str) -> ExternalAccount {
    ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
    }
}

fn visit(tenant_id: Uuid, subject: &str) -> ExternalVisit {
    ExternalVisit {
        tenant_id,
        account: account(subject),
        invitation: None,
        is_new_person: false,
        profile: ExternalProfile::default(),
    }
}

/// The provider names this address and vouches for it.
fn with_email(mut visit: ExternalVisit, address: &Contact) -> ExternalVisit {
    visit.profile.email = Some(Email::parse(address.entered()).unwrap());
    visit.profile.email_verified = true;
    visit
}

fn invited(mut visit: ExternalVisit, token: &str) -> ExternalVisit {
    visit.invitation = Some(token.to_owned());
    visit
}

const fn here(person_id: Uuid, tenant_id: Uuid) -> PersonHere {
    PersonHere {
        person_id,
        tenant_id,
        session: None,
    }
}

struct World {
    store: PgAuthStore,
    /// Closed: nobody comes in without an invitation.
    closed: Uuid,
    open: Uuid,
    /// Organizations and the memberships that write their invitations.
    hosts: [(Uuid, Uuid); 2],
    database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let (closed, open) = (tenant(&store).await, tenant(&store).await);
        store.set_self_signup(open, true).await.unwrap();
        let host = async |id, name| (id, member(&store, id, name).await.membership_id);
        let hosts = [
            host(closed, "first-host").await,
            host(open, "second-host").await,
        ];
        Self {
            database,
            store,
            closed,
            open,
            hosts,
        }
    }

    async fn enter(&self, visit: &ExternalVisit) -> AuthResult<ExternalSignIn> {
        self.store
            .sign_in_externally(visit, chrono::Utc::now())
            .await
    }

    async fn invite(&self, tenant_id: Uuid, token: &str, role_name: &str) {
        let now = chrono::Utc::now();
        let author = match self.hosts.iter().find(|host| host.0 == tenant_id) {
            Some(host) => host.1,
            None => {
                member(&self.store, tenant_id, "third-host")
                    .await
                    .membership_id
            }
        };
        let invitation = NewInvitation {
            id: Uuid::now_v7(),
            tenant_id,
            place_id: tenant_id,
            email: Email::parse(email("letter").entered()).unwrap(),
            locale: None,
            role_id: role(&self.store, tenant_id, role_name).await,
            requires_second_factor: false,
            token_hash: token.to_owned(),
            invited_by: author,
            expires_at: now + chrono::Duration::hours(1),
        };
        self.store.invite(ByServer, invitation, now).await.unwrap();
    }

    /// People, contacts, external accounts, memberships, and spent invitations, without the hosts.
    async fn counts(&self) -> [i64; 5] {
        let counts: Vec<i64> = sqlx::query_scalar(
            "SELECT ARRAY[(SELECT count(*) - 2 FROM auth_reader.person),
                          (SELECT count(*) - 2 FROM auth_reader.contact),
                          (SELECT count(*) FROM auth_reader.external_identity),
                          (SELECT count(*) - 2 FROM auth_reader.membership),
                          (SELECT count(*) FROM auth_reader.invitation
                           WHERE accepted_at IS NOT NULL)]",
        )
        .fetch_one(&self.database.superuser().await)
        .await
        .unwrap();
        counts.try_into().unwrap()
    }

    async fn run(&self, sql: impl Into<String>) {
        let sql = format!("SET search_path = auth_reader; {}", sql.into());
        run(&self.database.superuser().await, sql).await;
    }
}

/// Expect this error and nothing written.
macro_rules! refused {
    ($world:expr, $visit:expr, $error:pat) => {{
        let before = $world.counts().await;
        let answer = $world.enter(&$visit).await;
        assert!(matches!(answer, Err($error)), "{answer:?}");
        assert_eq!($world.counts().await, before);
    }};
}

#[tokio::test]
async fn one_account_is_one_person_at_every_organization() {
    let world = World::start().await;
    refused!(world, visit(world.closed, "1"), AuthError::AccessDenied(_));
    let mut first = with_email(visit(world.open, "1"), &email("aigul"));
    first.profile.name = Some(crate::test_text::get("external_profile").to_owned());
    let new = world.enter(&first).await.unwrap();
    assert!(new.is_new);
    assert!(role_names(&world.store, &new.member).await.is_empty());
    // The name and the address are only what the provider said.
    let person = world.store.find_person(new.member.person_id).await;
    let person = person.unwrap().unwrap();
    assert_eq!(
        person.display_name.as_deref(),
        Some(crate::test_text::get("external_profile"))
    );
    assert_eq!(person.name_confirmed_at, None);
    let by_email = world
        .store
        .find_member_by_contact(world.open, &email("aigul"))
        .await;
    assert!(by_email.unwrap().is_none());
    assert_eq!(world.counts().await, [1, 1, 1, 1, 0]);

    let again = world.enter(&visit(world.open, "1")).await.unwrap();
    assert!(!again.is_new && again.member == new.member);

    // The same person at another organization: no second record.
    refused!(
        world,
        visit(world.closed, "1"),
        AuthError::MembershipRequired
    );
    world.invite(world.closed, "letter", "coordinator").await;
    let there = invited(visit(world.closed, "1"), "letter");
    let joined = world.enter(&there).await.unwrap();
    assert!(!joined.is_new);
    assert_eq!(joined.member.person_id, new.member.person_id);
    assert_eq!(
        role_names(&world.store, &joined.member).await,
        ["coordinator"]
    );
    assert_eq!(world.counts().await, [1, 1, 1, 2, 1]);
}

#[tokio::test]
async fn an_invitation_is_spent_once_and_only_when_it_lets_somebody_in() {
    let world = World::start().await;
    world.invite(world.closed, "letter", "member").await;
    let first = world
        .enter(&invited(visit(world.closed, "1"), "letter"))
        .await
        .unwrap();
    assert_eq!(role_names(&world.store, &first.member).await, ["member"]);
    let second = invited(visit(world.closed, "2"), "letter");
    refused!(world, second, AuthError::AccessDenied(_));
    // An invitation of another organization opens nothing, not even where sign-up is open.
    world.invite(world.closed, "other", "member").await;
    refused!(
        world,
        invited(visit(world.open, "2"), "other"),
        AuthError::AccessDenied(_)
    );
    // Somebody who takes part already keeps it for another person.
    world
        .enter(&invited(visit(world.closed, "1"), "other"))
        .await
        .unwrap();
    assert_eq!(world.counts().await[4], 1);

    // It has an end.
    world.invite(world.closed, "old", "member").await;
    world
        .run("UPDATE invitation SET expires_at = now() WHERE token_hash = 'old'")
        .await;
    refused!(
        world,
        invited(visit(world.closed, "3"), "old"),
        AuthError::AccessDenied(_)
    );

    // Two people with one letter at once.
    let (a, b) = (
        invited(visit(world.closed, "3"), "other"),
        invited(visit(world.closed, "4"), "other"),
    );
    let (a, b) = tokio::join!(world.enter(&a), world.enter(&b));
    assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    assert_eq!(world.counts().await, [2, 0, 2, 2, 2]);
}

#[tokio::test]
async fn whoever_is_stopped_does_not_come_back_through_a_provider() {
    let world = World::start().await;
    let (store, now) = (&world.store, chrono::Utc::now());
    let member = world.enter(&visit(world.open, "1")).await.unwrap().member;
    super::support::member(store, world.open, "owner").await;
    world.invite(world.open, "letter", "keeper").await;
    let back = invited(visit(world.open, "1"), "letter");
    let (tenant_id, id) = (world.open, member.membership_id);

    store
        .suspend_member(ByServer, tenant_id, id, now)
        .await
        .unwrap();
    refused!(world, back, AuthError::InvalidCredentials);
    store
        .resume_member(ByServer, tenant_id, id, now)
        .await
        .unwrap();
    store.block_person(member.person_id, now).await.unwrap();
    refused!(world, back, AuthError::InvalidCredentials);
    refused!(
        world,
        visit(world.closed, "1"),
        AuthError::InvalidCredentials
    );
    store.unblock_person(member.person_id, now).await.unwrap();
    // The account came with a merged record: it opens no new one either.
    world
        .run("UPDATE external_identity SET use = 'former'")
        .await;
    refused!(world, back, AuthError::InvalidCredentials);
    world
        .run("UPDATE external_identity SET use = 'sign_in'")
        .await;

    // Whoever has left may be let in again.
    store
        .end_member(ByServer, tenant_id, id, now)
        .await
        .unwrap();
    let returned = world.enter(&back).await.unwrap();
    assert_eq!(returned.member.membership_id, id);
    assert_eq!(role_names(&world.store, &returned.member).await, ["keeper"]);
}

#[tokio::test]
async fn an_address_of_somebody_else_leads_to_a_hint_and_not_to_their_account() {
    let world = World::start().await;
    let owner = member(&world.store, world.closed, "aigul").await;
    let address = email("aigul");
    let open = with_email(visit(world.open, "1"), &address);
    refused!(world, open, AuthError::ExistingAccount);
    // Closed sign-up: the hint is only for whoever takes part here.
    let closed = with_email(visit(world.closed, "1"), &address);
    refused!(world, closed, AuthError::ExistingAccount);
    let third = tenant(&world.store).await;
    let elsewhere = with_email(visit(third, "1"), &address);
    refused!(world, elsewhere, AuthError::AccessDenied(_));
    // The invitation is not spent on a hint.
    world.invite(third, "letter", "member").await;
    refused!(
        world,
        invited(elsewhere.clone(), "letter"),
        AuthError::ExistingAccount
    );

    // An address the provider does not vouch for would let anybody ask who is here.
    let mut unproved = with_email(visit(world.open, "2"), &address);
    unproved.profile.email_verified = false;
    assert!(world.enter(&unproved).await.unwrap().is_new);

    // The owner signs in the usual way and links the account.
    let link = |person_id, subject| {
        let (store, tenant) = (world.store.clone(), world.open);
        async move {
            let now = chrono::Utc::now();
            store
                .link_external(
                    here(person_id, tenant),
                    &account(subject),
                    &Occasion::at(now),
                )
                .await
        }
    };
    link(owner.person_id, "1").await.unwrap();
    let hers = world.enter(&closed).await.unwrap();
    assert_eq!(hers.member.person_id, owner.person_id);

    // The address went over to another person, who says so.
    let mut new_owner = with_email(visit(third, "3"), &address);
    new_owner.is_new_person = true;
    refused!(world, new_owner, AuthError::AccessDenied(_));
    let new_owner = world.enter(&invited(new_owner, "letter")).await.unwrap();
    assert!(new_owner.is_new && new_owner.member.person_id != owner.person_id);
    let by_email = world
        .store
        .find_member_by_contact(world.closed, &address)
        .await;
    assert_eq!(by_email.unwrap().unwrap().person_id, owner.person_id);
    let taken = link(owner.person_id, "3").await;
    assert!(
        matches!(taken, Err(AuthError::IdentityAlreadyLinked)),
        "{taken:?}"
    );
}

#[tokio::test]
async fn two_pages_of_one_newcomer_make_one_record() {
    let world = World::start().await;
    for subject in ["1", "2", "3", "4", "5"] {
        let visit = visit(world.open, subject);
        let (a, b) = tokio::join!(world.enter(&visit), world.enter(&visit));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.member.person_id, b.member.person_id);
        assert_ne!(a.is_new, b.is_new);
    }
    // A known person joins from two pages at once.
    world.invite(world.closed, "letter", "member").await;
    let visit = invited(visit(world.closed, "1"), "letter");
    let (a, b) = tokio::join!(world.enter(&visit), world.enter(&visit));
    assert_eq!(a.unwrap().member, b.unwrap().member);
    assert_eq!(world.counts().await, [5, 0, 5, 6, 1]);
}

/// A block that comes while the person joins is not passed by.
#[tokio::test]
async fn joining_waits_for_a_block_and_sees_it() {
    let world = World::start().await;
    let person_id = world
        .enter(&visit(world.open, "1"))
        .await
        .unwrap()
        .member
        .person_id;
    world.invite(world.closed, "letter", "member").await;
    let mut block = world.store.db().identity_write().await.unwrap();
    crate::store::block_person(&mut block, person_id, chrono::Utc::now())
        .await
        .unwrap();
    let visit = invited(visit(world.closed, "1"), "letter");
    let (answer, ()) = tokio::join!(world.enter(&visit), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        block.commit().await.unwrap();
    });
    assert!(
        matches!(answer, Err(AuthError::InvalidCredentials)),
        "{answer:?}"
    );
    assert_eq!(world.counts().await, [1, 0, 1, 1, 0]);
}

/// The last statement fails: no person without a way in, and the invitation is still good.
#[tokio::test]
async fn a_failure_at_any_step_leaves_nothing() {
    let world = World::start().await;
    world.invite(world.closed, "letter", "member").await;
    let visit = invited(
        with_email(visit(world.closed, "1"), &email("aigul")),
        "letter",
    );
    for table in [
        "person",
        "contact",
        "external_identity",
        "invitation",
        "membership",
    ] {
        world
            .run(format!(
                "CREATE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'broken'; END $$;
                 CREATE TRIGGER fail BEFORE INSERT OR UPDATE ON {table}
                 FOR EACH ROW EXECUTE FUNCTION fail()"
            ))
            .await;
        assert!(world.enter(&visit).await.is_err(), "{table}");
        assert_eq!(world.counts().await, [0; 5], "{table}");
        world
            .run(format!(
                "DROP TRIGGER fail ON {table}; DROP FUNCTION fail()"
            ))
            .await;
    }
    assert!(world.enter(&visit).await.unwrap().is_new);
}

#[tokio::test]
async fn a_project_undoes_the_sign_in_together_with_its_own_work() {
    let target = Target::reader();
    let world = World::start().await;
    let pool = world.database.pool(PROJECT_APP, 2).await;
    let shared = world.database.connect_shared(&target, &pool).await;
    let visit = visit(world.open, "1");
    let mut project = pool.begin().await.unwrap();
    let entered = shared
        .db()
        .in_identity(&mut project, async |module| {
            sign_in_externally(module, &visit, chrono::Utc::now()).await
        })
        .await;
    assert!(entered.unwrap().is_new);
    project.rollback().await.unwrap();
    assert_eq!(world.counts().await, [0; 5]);
}

#[tokio::test]
async fn the_last_way_to_sign_in_stays() {
    let world = World::start().await;
    let now = chrono::Utc::now();
    let person = world
        .enter(&visit(world.open, "0"))
        .await
        .unwrap()
        .member
        .person_id;
    let store = &world.store;
    let now_occasion = Occasion::at(now);
    let unlink = |subject: &'static str| {
        store.unlink_external(
            here(person, world.open),
            ISSUER,
            subject,
            RemovalProof::default(),
            &now_occasion,
        )
    };
    let last =
        |answer: &AuthResult<RemovalOutcome>| matches!(answer, Err(AuthError::LastAuthMethodGuard));

    let answer = unlink("0").await;
    assert!(last(&answer), "{answer:?}");
    let answer = unlink("unknown").await;
    assert!(matches!(answer, Err(AuthError::NotFound(_))), "{answer:?}");
    // Two devices remove the last two at once: the second one waits for the first.
    store
        .link_external(here(person, world.open), &account("1"), &Occasion::at(now))
        .await
        .unwrap();
    let mut first = store.db().identity_write().await.unwrap();
    assert_eq!(
        unlink_external(
            &mut first,
            here(person, world.open),
            ISSUER,
            "0",
            RemovalProof::default(),
            &now_occasion,
        )
        .await
        .unwrap(),
        RemovalOutcome::Removed
    );
    let (second, ()) = tokio::join!(unlink("1"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        first.commit().await.unwrap();
    });
    assert!(last(&second), "{second:?}");
    store
        .link_external(here(person, world.open), &account("0"), &Occasion::at(now))
        .await
        .unwrap();
    // The account of a merged record is not a way in, and neither is an unproved address.
    world
        .run(format!(
            "UPDATE external_identity SET use = 'former' WHERE subject = '1';
             INSERT INTO contact (id, person_id, kind, entered, value_key)
             VALUES (uuidv7(), '{person}', 'email', 'a@x.example', 'a@x.example')"
        ))
        .await;
    assert!(last(&unlink("0").await));
    // Proved once more by the same person it signs in again.
    store
        .link_external(here(person, world.open), &account("1"), &Occasion::at(now))
        .await
        .unwrap();
    assert_eq!(unlink("0").await.unwrap(), RemovalOutcome::Removed);
    // A password and a passkey are asked for only after a proved address: alone they open nothing.
    world
        .run(format!(
            "INSERT INTO password_credential (person_id, hash) VALUES ('{person}', 'x');
             INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, label)
             VALUES (uuidv7(), '{person}', 'example.org', 'key', '{{}}', 'phone')"
        ))
        .await;
    assert!(last(&unlink("1").await));
    // A proved address is enough by itself.
    world
        .run(
            "DELETE FROM password_credential; DELETE FROM passkey;
             UPDATE contact SET verified_at = now() WHERE value_key = 'a@x.example'",
        )
        .await;
    assert_eq!(unlink("1").await.unwrap(), RemovalOutcome::Removed);
}

#[tokio::test]
async fn unlinking_an_external_account_defers_when_only_a_fresh_entrance_remains() {
    let world = World::start().await;
    let t0 =
        chrono::DateTime::from_timestamp_micros(chrono::Utc::now().timestamp_micros()).unwrap();
    let person = world
        .enter(&visit(world.open, "old-ext"))
        .await
        .unwrap()
        .member
        .person_id;
    let t10 = t0 + chrono::TimeDelta::days(10);
    world
        .store
        .link_external(
            here(person, world.open),
            &account("fresh-ext"),
            &Occasion::at(t10),
        )
        .await
        .unwrap();

    let who = here(person, world.open);
    // Unlinking old-ext (10 days old) without mature 2FA is deferred by 7 days.
    let outcome = world
        .store
        .unlink_external(
            who,
            ISSUER,
            "old-ext",
            RemovalProof::default(),
            &Occasion::at(t10),
        )
        .await
        .unwrap();
    let RemovalOutcome::Scheduled { leaves_at } = outcome else {
        panic!("expected scheduled unlink, got {outcome:?}");
    };
    assert_eq!(leaves_at, t10 + OLDER_WINS_GRACE);

    // Re-linking the already-active `old-ext` must NOT silently clear `leaves_at`!
    world
        .store
        .link_external(who, &account("old-ext"), &Occasion::at(t10))
        .await
        .unwrap();
    let still_scheduled = world
        .store
        .unlink_external(
            who,
            ISSUER,
            "old-ext",
            RemovalProof::default(),
            &Occasion::at(t10 + chrono::TimeDelta::hours(1)),
        )
        .await
        .unwrap();
    assert_eq!(still_scheduled, RemovalOutcome::Scheduled { leaves_at });

    // Owner cancels the scheduled unlink, then re-schedules and lets it finish at `leaves_at`.
    world
        .store
        .cancel_external_unlink(who, ISSUER, "old-ext", t10)
        .await
        .unwrap();
    assert!(matches!(
        world
            .store
            .cancel_external_unlink(who, ISSUER, "old-ext", t10)
            .await,
        Err(AuthError::NotFound(_))
    ));
    let RemovalOutcome::Scheduled { leaves_at } = world
        .store
        .unlink_external(
            who,
            ISSUER,
            "old-ext",
            RemovalProof::default(),
            &Occasion::at(t10),
        )
        .await
        .unwrap()
    else {
        panic!("expected scheduled unlink");
    };
    assert_eq!(
        world
            .store
            .finish_leaving_entrances(leaves_at)
            .await
            .unwrap(),
        1
    );
    // Audit log recorded scheduled, cancelled, re-scheduled, and finalized unlink entries.
    let entries = world
        .store
        .read_audit(world.open, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.contains(&"auth.external_identity_unlink_scheduled"),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"auth.external_identity_unlink_cancelled"),
        "{actions:?}"
    );
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.external_identity_unlinked"
                && e.actor_kind == "system"
                && e.target_id == Some(person)
        }),
        "expected system audit entry from finish_leaving_entrances: {entries:?}"
    );
    // old-ext is gone; fresh-ext still signs in.
    assert!(
        world
            .enter(&visit(world.open, "old-ext"))
            .await
            .unwrap()
            .is_new
    );
    assert_eq!(
        world
            .enter(&visit(world.open, "fresh-ext"))
            .await
            .unwrap()
            .member
            .person_id,
        person
    );
}

#[tokio::test]
async fn an_account_is_linked_only_to_somebody_who_may_sign_in() {
    let world = World::start().await;
    let now = chrono::Utc::now();
    let with_password = NewPerson {
        password_hash: Some(SecretString::from("not a real digest")),
        ..person("aigul")
    };
    let id = world
        .store
        .create_person(with_password, now)
        .await
        .unwrap()
        .id;
    world.store.block_person(id, now).await.unwrap();
    let answer = world
        .store
        .link_external(here(id, world.open), &account("1"), &Occasion::at(now))
        .await;
    assert!(
        matches!(answer, Err(AuthError::InvalidCredentials)),
        "{answer:?}"
    );
    assert_eq!(world.counts().await[2], 0);
    // Organizations have no way to an account, not even to see it.
    let table = TABLES
        .iter()
        .find(|table| table.name == "external_identity");
    assert_eq!(table.unwrap().tenant, crate::Rights::None);
}

/// Somebody who has an account already, for example with a password, is let in by an invitation.
#[tokio::test]
async fn an_invitation_lets_in_a_person_who_exists() {
    let world = World::start().await;
    let now = chrono::Utc::now();
    let reader = member(&world.store, world.open, "aigul").await;
    world.invite(world.closed, "letter", "coordinator").await;
    let accept = || {
        let store = &world.store;
        store.accept_invitation(world.closed, "letter", reader.person_id, now)
    };
    let joined = accept().await.unwrap();
    assert_eq!(joined.person_id, reader.person_id);
    assert_eq!(joined.tenant_id, world.closed);
    assert_eq!(role_names(&world.store, &joined).await, ["coordinator"]);
    let again = accept().await;
    assert!(
        matches!(again, Err(AuthError::AccessDenied(_))),
        "{again:?}"
    );

    // A member who takes another one keeps the roles, and the invitation is still good.
    world.invite(world.closed, "second", "keeper").await;
    let store = &world.store;
    let taken = store
        .accept_invitation(world.closed, "second", reader.person_id, now)
        .await;
    assert!(matches!(taken, Err(AuthError::Conflict(_))), "{taken:?}");
    assert_eq!(world.counts().await[4], 1);
}

/// The token came by mail, so whoever brings it reads that address, and no other one.
#[tokio::test]
async fn an_invitation_proves_the_address_it_went_to() {
    let world = World::start().await;
    let letter = email("letter");
    let with_token = |subject: &str, address: &Contact, token: &str| {
        let mut visit = invited(with_email(visit(world.closed, subject), address), token);
        // The provider says nothing about it.
        visit.profile.email_verified = false;
        visit
    };
    let owner = async |address: &Contact| {
        let found = world.store.find_member_by_contact(world.closed, address);
        found.await.unwrap().map(|member| member.person_id)
    };

    world.invite(world.closed, "one", "member").await;
    let other = with_token("1", &email("other"), "one");
    assert!(world.enter(&other).await.unwrap().is_new);
    assert_eq!(owner(&email("other")).await, None);
    assert_eq!(owner(&letter).await, None);

    world.invite(world.closed, "two", "member").await;
    let same = with_token("2", &letter, "two");
    let first = world.enter(&same).await.unwrap().member.person_id;
    assert_eq!(owner(&letter).await, Some(first));

    // The next letter to the same address: somebody has proved it already.
    world.invite(world.closed, "three", "member").await;
    let mut again = with_token("3", &letter, "three");
    refused!(world, again, AuthError::ExistingAccount);
    again.is_new_person = true;
    let second = world.enter(&again).await.unwrap();
    assert!(second.is_new && second.member.person_id != first);
    assert_eq!(owner(&letter).await, Some(first));
}

/// The queue of the organization comes before the person. In the other order the block would wait
/// for the newcomer and the newcomer for the block.
#[tokio::test]
async fn a_newcomer_with_an_invitation_holds_nobody_while_waiting_for_the_queue() {
    let world = World::start().await;
    let now = chrono::Utc::now();
    let known = world.enter(&visit(world.open, "1")).await.unwrap().member;
    world.invite(world.closed, "letter", "member").await;
    let mut change = world.store.db().identity_write().await.unwrap();
    let both = [world.open, world.closed].into();
    change.change_rights_of(&both).await.unwrap();
    let visit = invited(visit(world.closed, "1"), "letter");
    let (answer, ()) = tokio::join!(world.enter(&visit), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let block = crate::store::block_person(&mut change, known.person_id, now);
        let block = tokio::time::timeout(Duration::from_millis(700), block).await;
        block.expect("the newcomer holds the person").unwrap();
        change.commit().await.unwrap();
    });
    assert!(
        matches!(answer, Err(AuthError::InvalidCredentials)),
        "{answer:?}"
    );
}

/// Somebody who gets into an open session adds a way of their own. The owner has to see it.
#[tokio::test]
async fn the_log_says_when_an_account_was_linked_and_unlinked() {
    let world = World::start().await;
    let (store, now) = (&world.store, chrono::Utc::now());
    let enter = async |subject| {
        let entered = world.enter(&visit(world.open, subject)).await.unwrap();
        entered.member.person_id
    };
    let (alice, bob) = (enter("alice-1").await, enter("bob-1").await);
    let session = Uuid::now_v7();
    let who = PersonHere {
        session: Some(session),
        ..here(alice, world.open)
    };
    let occasion = Occasion::at(now);
    store
        .link_external(who, &account("alice-2"), &occasion)
        .await
        .unwrap();
    let taken = store.link_external(who, &account("bob-1"), &occasion).await;
    assert!(matches!(taken, Err(AuthError::IdentityAlreadyLinked)));
    assert_eq!(
        store
            .unlink_external(who, ISSUER, "alice-1", RemovalProof::default(), &occasion)
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    let last = store
        .unlink_external(who, ISSUER, "alice-2", RemovalProof::default(), &occasion)
        .await;
    assert!(matches!(last, Err(AuthError::LastAuthMethodGuard)));
    store.settle_refusals().await;

    let read = async |person| {
        let page = AuditQuery::new(AuditAbout::DoneBy(person), 100);
        let mut entries = store.read_audit(world.open, page).await.unwrap();
        entries.sort_by_key(|entry| entry.id);
        entries
    };
    let entries = read(alice).await;
    let told: Vec<_> = entries
        .iter()
        .map(|entry| (entry.action.as_str(), entry.result.as_str()))
        .collect();
    let (linked, unlinked) = (
        "auth.external_identity_linked",
        "auth.external_identity_unlinked",
    );
    assert_eq!(
        told,
        [
            (linked, "done"),
            (linked, "done"),
            (linked, "failed"),
            (unlinked, "done")
        ]
    );
    assert_eq!(entries[1].session_id, Some(session));
    assert_eq!(
        entries[2].reason.as_deref(),
        Some("identity_already_linked")
    );
    // The provider is named, and neither the account nor its owner is.
    assert_eq!(
        entries[2].details,
        serde_json::json!({ "provider": "google" })
    );
    assert_eq!(entries[2].target_id, None);
    assert_eq!(read(bob).await.len(), 1);
}

#[tokio::test]
async fn linking_the_same_account_again_writes_no_audit_entry_or_letter() {
    let world = World::start().await;
    let (store, now) = (&world.store, chrono::Utc::now());
    let alice = member(store, world.open, "alice").await;
    let session = Uuid::now_v7();
    let who = PersonHere {
        session: Some(session),
        ..here(alice.person_id, world.open)
    };
    let occasion = Occasion::at(now);

    store
        .link_external(who, &account("alice-1"), &occasion)
        .await
        .unwrap();
    let letters = store.take_letters(now, 50).await.unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].event, SecurityEvent::AccountLinked);
    store.finish_letter(letters[0].id).await.unwrap();

    // Linking the same already-active account again changes nothing: no audit entry and no letter.
    store
        .link_external(who, &account("alice-1"), &occasion)
        .await
        .unwrap();
    store.settle_refusals().await;

    let page = AuditQuery::new(AuditAbout::DoneBy(alice.person_id), 100);
    let entries = store.read_audit(world.open, page).await.unwrap();
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].action, "auth.external_identity_linked");
    assert_eq!(entries[0].result, "done");
    assert_eq!(entries[0].session_id, Some(session));
    assert!(store.take_letters(now, 50).await.unwrap().is_empty());
}

#[tokio::test]
async fn external_accounts_are_listed_and_unlinked_by_id_without_losing_the_last_way_in() {
    let world = World::start().await;
    let t0 = chrono::Utc::now();
    let t1 = t0 + chrono::Duration::seconds(10);
    let t2 = t0 + chrono::Duration::seconds(20);
    let person = world
        .enter(&visit(world.open, "google-1"))
        .await
        .unwrap()
        .member
        .person_id;
    let who = here(person, world.open);
    let bob = member(&world.store, world.open, "bob").await.person_id;
    let github = ExternalAccount {
        provider_kind: OAuthProviderKind::GitHub,
        issuer: "https://github.com".to_owned(),
        subject: "gh-1".to_owned(),
    };
    let former_apple = ExternalAccount {
        provider_kind: OAuthProviderKind::Apple,
        issuer: "https://appleid.apple.com".to_owned(),
        subject: "apple-former".to_owned(),
    };
    world
        .store
        .link_external(who, &github, &Occasion::at(t1))
        .await
        .unwrap();
    world
        .store
        .link_external(who, &former_apple, &Occasion::at(t2))
        .await
        .unwrap();
    let former_id = world
        .store
        .list_external(person)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.subject == "apple-former")
        .unwrap()
        .id;
    world
        .run(format!(
            "UPDATE external_identity SET use = 'former' WHERE id = '{former_id}'"
        ))
        .await;

    let listed = world.store.list_external(person).await.unwrap();
    assert_eq!(listed.len(), 2, "former merged account must not be listed");
    assert_eq!(listed[0].provider_kind, OAuthProviderKind::Google);
    assert_eq!(listed[1].provider_kind, OAuthProviderKind::GitHub);
    assert!(listed[0].linked_at <= listed[1].linked_at);

    // Former accounts stay taken and another person cannot unlink Alice's account.
    let now = t2 + chrono::TimeDelta::seconds(10);
    for (actor, target) in [(who, former_id), (here(bob, world.open), listed[0].id)] {
        let refused = world
            .store
            .unlink_external_by_id(actor, target, RemovalProof::default(), &Occasion::at(now))
            .await;
        assert!(
            matches!(refused, Err(AuthError::NotFound(_))),
            "{refused:?}"
        );
    }

    // Two concurrent unlink_external_by_id calls on the last two fresh accounts leave one behind.
    let occasion = Occasion::at(now);
    let mut first = world.store.db().identity_write().await.unwrap();
    assert_eq!(
        unlink_external_by_id(
            &mut first,
            who,
            listed[0].id,
            RemovalProof::default(),
            &occasion,
        )
        .await
        .unwrap(),
        RemovalOutcome::Removed
    );
    let (second, ()) = tokio::join!(
        world
            .store
            .unlink_external_by_id(who, listed[1].id, RemovalProof::default(), &occasion),
        async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            first.commit().await.unwrap();
        }
    );
    assert!(
        matches!(second, Err(AuthError::LastAuthMethodGuard)),
        "{second:?}"
    );
    assert_eq!(world.store.list_external(person).await.unwrap().len(), 1);

    // Once a proved email exists, the remaining fresh external account unlinks immediately
    // and writes an AccountUnlinked letter.
    let _ = world.store.take_letters(now, 50).await.unwrap();
    world
        .run(format!(
            "INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, is_primary)
             VALUES (uuidv7(), '{person}', 'email', 'alice@x.example', 'alice@x.example', now(), true)"
        ))
        .await;
    assert_eq!(
        world
            .store
            .unlink_external_by_id(
                who,
                listed[1].id,
                RemovalProof::default(),
                &Occasion::at(now),
            )
            .await
            .unwrap(),
        RemovalOutcome::Removed
    );
    assert!(world.store.list_external(person).await.unwrap().is_empty());
    let letters = world.store.take_letters(now, 10).await.unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].event, SecurityEvent::AccountUnlinked);
    assert_eq!(letters[0].detail.as_deref(), Some("GitHub"));
}

#[tokio::test]
async fn unlink_external_by_id_defers_for_seven_days_and_can_be_cancelled() {
    let world = World::start().await;
    let t0 =
        chrono::DateTime::from_timestamp_micros(chrono::Utc::now().timestamp_micros()).unwrap();
    let person = world
        .enter(&visit(world.open, "old-google"))
        .await
        .unwrap()
        .member
        .person_id;
    let who = here(person, world.open);
    let old_id = world.store.list_external(person).await.unwrap()[0].id;

    let t10 = t0 + chrono::TimeDelta::days(10);
    world
        .store
        .link_external(
            who,
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GitHub,
                issuer: "https://github.com".to_owned(),
                subject: "fresh-gh".to_owned(),
            },
            &Occasion::at(t10),
        )
        .await
        .unwrap();

    // Unlinking old-google when only fresh-gh remains schedules leaves_at = t10 + 7d.
    let outcome = world
        .store
        .unlink_external_by_id(who, old_id, RemovalProof::default(), &Occasion::at(t10))
        .await
        .unwrap();
    let RemovalOutcome::Scheduled { leaves_at } = outcome else {
        panic!("expected scheduled unlink, got {outcome:?}");
    };
    assert_eq!(leaves_at, t10 + OLDER_WINS_GRACE);

    let listed = world.store.list_external(person).await.unwrap();
    let old_row = listed.iter().find(|acc| acc.id == old_id).unwrap();
    assert_eq!(old_row.leaves_at, Some(leaves_at));

    // Owner cancels via cancel_external_unlink_by_id.
    world
        .store
        .cancel_external_unlink_by_id(who, old_id, t10)
        .await
        .unwrap();
    let listed = world.store.list_external(person).await.unwrap();
    let old_row = listed.iter().find(|acc| acc.id == old_id).unwrap();
    assert_eq!(old_row.leaves_at, None);
    assert!(matches!(
        world
            .store
            .cancel_external_unlink_by_id(who, old_id, t10)
            .await,
        Err(AuthError::NotFound(_))
    ));
}

#[tokio::test]
async fn list_external_identities_bounds_to_max_export_items_oldest_first() {
    let world = World::start().await;
    let (store, now) = (&world.store, chrono::Utc::now());
    let alice = member(store, world.open, "alice-ext-cap").await;
    let total = i64::try_from(oxi_auth_core::dto::MAX_EXPORT_ITEMS + 15).unwrap();

    let mut tx = store.db().identity_write().await.unwrap();
    sqlx::query(
        r#"
        INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, use, linked_at)
        SELECT uuidv7(), $1, 'oidc', $2, 'sub-' || lpad(i::text, 4, '0'), 'sign_in',
               $3 + make_interval(secs => i)
        FROM generate_series(0, $4 - 1) AS i
        "#,
    )
    .bind(alice.person_id)
    .bind(ISSUER)
    .bind(now)
    .bind(total)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let listed = store
        .list_external_identities(alice.person_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), oxi_auth_core::dto::MAX_EXPORT_ITEMS);
    assert_eq!(listed[0].subject, "sub-0000");
    assert_eq!(
        listed[oxi_auth_core::dto::MAX_EXPORT_ITEMS - 1].subject,
        format!("sub-{:04}", oxi_auth_core::dto::MAX_EXPORT_ITEMS - 1)
    );
    for pair in listed.windows(2) {
        assert!(
            pair[0].linked_at <= pair[1].linked_at,
            "external identities must be ordered oldest first"
        );
    }
}
