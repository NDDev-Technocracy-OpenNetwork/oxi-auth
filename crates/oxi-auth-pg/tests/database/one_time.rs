//! Attempts and one-time state under load, inside a project transaction, and over time.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use oxi_auth_core::address_code::{
    AddressCodePolicy, EMAIL_CODE_TTL, StartAddressCodeRequest, StartedAddressCode,
    VerifiedAddressCode, VerifyAddressCodeRequest, email_target_hash, stranger_email_code_limits,
};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::contact::{Contact, ContactKind, Email};
use oxi_auth_core::factors::generate_email_otp;
use oxi_auth_core::mail::{
    Language, Mail, MailDelay, MailError, MailKind, MailPlace, MailSender, MailValue,
};
use oxi_auth_core::one_time::{
    self, ADDRESS_PROOF_TTL, AddressProof, CODE_ATTEMPTS, CodeChannel, CodePurpose, OneTimeCode,
    OneTimeRecord, ReplayGuard, check_code, hash_code_id,
};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PeopleRules};
use oxi_auth_core::ports::{
    AttemptStore, AuditStore, ByServer, ContactStore, MembershipStore, OneTimeStore, PeopleStore,
    PlaceSpec, PlaceStore,
};
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::totp::MfaChallengeRecord;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::PgPool;
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, READER_APP, READER_APP_IDENTITY, Target, email, person, run, tenant,
};
use crate::store::attempts::TAKE;
use crate::store::{
    create_member, redeem_address_proof, start_address_validation, verify_address_validation,
};
use crate::{AuthDb, AuthPools, PgAuthStore};

#[path = "../../../oxi-auth-core/tests/contract/attempts.rs"]
mod contract;

const SECRET: &[u8] = b"secret-of-the-test-server";

/// One copy of the server with `connections` for the identity mode.
async fn server(database: &Database, connections: u32) -> PgAuthStore {
    let target = Target::reader();
    let pools = database.separate(READER_APP, 2, READER_APP_IDENTITY, connections);
    let db = AuthDb::connect(target.schema, target.rule, pools, target.catalog).await;
    PgAuthStore::new(db.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_counts_attempts() {
    let database = Database::with(&Target::reader()).await;
    let (first, second) = (server(&database, 8).await, server(&database, 8).await);
    contract::check_all(first, second).await;
}

/// Works for ten minutes.
fn one_time_code(tenant_id: Uuid, id: &str) -> (OneTimeCode, String) {
    let purpose = CodePurpose::SignIn;
    let (code, code_hash) = generate_email_otp(tenant_id, "target", purpose, SECRET);
    let record = OneTimeCode {
        id_hash: hash_code_id(id),
        tenant_id,
        person_id: None,
        channel: CodeChannel::Email,
        purpose,
        claim: None,
        target_hash: "target".to_owned(),
        code_hash,
        attempts_left: CODE_ATTEMPTS,
        expires_at: Utc::now() + TimeDelta::minutes(10),
    };
    (record, code.expose_secret().to_owned())
}

async fn put_code(store: &PgAuthStore, tenant_id: Uuid, id: &str) -> String {
    let (record, code) = one_time_code(tenant_id, id);
    store.put_code(record, Utc::now()).await.unwrap();
    code
}

async fn check(store: &PgAuthStore, id: &str, code: &str) -> bool {
    let purpose = CodePurpose::SignIn;
    let channel = CodeChannel::Email;
    check_code(store, id, channel, purpose, code, SECRET, Utc::now())
        .await
        .is_ok()
}

/// A digest that matches nothing, counted by how many attempts are left afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hundred_wrong_codes_at_once_are_five_comparisons() {
    let database = Database::with(&Target::reader()).await;
    let stores = [server(&database, 8).await, server(&database, 8).await];
    let tenant_id = tenant(&stores[0]).await;
    let code = put_code(&stores[0], tenant_id, "guessed").await;

    let id_hash = hash_code_id("guessed");
    let tasks: Vec<_> = (0..200)
        .map(|i| {
            let (store, id_hash) = (stores[i % 2].clone(), id_hash.clone());
            tokio::spawn(async move {
                let purpose = CodePurpose::SignIn;
                let tried = store.try_code(&id_hash, CodeChannel::Email, purpose, Utc::now());
                tried.await.unwrap().is_some()
            })
        })
        .collect();
    let mut compared = 0;
    for task in tasks {
        compared += u32::from(task.await.unwrap());
    }
    assert_eq!(compared, u32::from(CODE_ATTEMPTS));
    assert!(
        !check(&stores[1], "guessed", &code).await,
        "the right code comes too late"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_many_right_codes_at_once_one_is_accepted() {
    let database = Database::with(&Target::reader()).await;
    let stores = [server(&database, 8).await, server(&database, 8).await];
    let tenant_id = tenant(&stores[0]).await;
    for round in 0..20 {
        let id = Arc::new(format!("right-{round}"));
        let code = Arc::new(put_code(&stores[0], tenant_id, &id).await);
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let (store, id, code) = (stores[i % 2].clone(), Arc::clone(&id), Arc::clone(&code));
                tokio::spawn(async move { check(&store, &id, &code).await })
            })
            .collect();
        let mut accepted = 0;
        for task in tasks {
            accepted += u32::from(task.await.unwrap());
        }
        assert_eq!(accepted, 1);
    }
}

#[tokio::test]
async fn a_code_is_bound_to_its_purpose_and_channel() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 2).await;
    let tenant_id = tenant(&store).await;
    let code = put_code(&store, tenant_id, "bound").await;
    let now = Utc::now();
    let id_hash = hash_code_id("bound");
    let login = CodePurpose::SignIn;
    for (channel, purpose) in [
        (CodeChannel::Phone, login),
        (CodeChannel::Email, CodePurpose::AccountRecovery),
    ] {
        // More often than the code has attempts.
        for _ in 0..=CODE_ATTEMPTS {
            let tried = store
                .try_code(&id_hash, channel, purpose, now)
                .await
                .unwrap();
            assert!(tried.is_none());
        }
    }
    assert!(check(&store, "bound", &code).await);
}

fn challenge(tenant_id: Uuid, person_id: Uuid, id: &str) -> MfaChallengeRecord {
    MfaChallengeRecord {
        challenge_id: id.to_owned(),
        tenant_id,
        person_id,
        client_id: "web".to_owned(),
        client: ClientKind::Browser,
        issue_id_token: false,
        nonce: None,
        person_epoch: Some(0),
        membership_epoch: Some(0),
        sender_binding_hash: None,
        methods: vec!["totp".to_owned()],
        primary_amr: vec!["pwd".to_owned()],
        expires_at: Utc::now() + TimeDelta::minutes(5),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_step_is_taken_once() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let tenant_id = tenant(&store).await;
    let user = store
        .create_person(person("reader"), Utc::now())
        .await
        .unwrap();
    let now = Utc::now();

    let record = challenge(tenant_id, user.id, "secret-id");
    one_time::put(&store, record.clone(), now).await.unwrap();
    let superuser = database.superuser().await;
    let stored: String =
        sqlx::query_scalar("SELECT id_hash || payload::text FROM auth_reader.one_time_values")
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(!stored.contains("secret-id"), "the id is the key: {stored}");

    let other: Option<MfaChallengeRecord> = one_time::take(&store, "another", now).await.unwrap();
    assert!(other.is_none());
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move {
                one_time::take::<_, MfaChallengeRecord>(&store, "secret-id", Utc::now())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut taken = Vec::new();
    for task in tasks {
        taken.extend(task.await.unwrap());
    }
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].challenge_id, "secret-id");
    assert_eq!(taken[0].person_id, user.id);

    let late = challenge(tenant_id, user.id, "late");
    let after = late.expires_at();
    one_time::put(&store, late, now).await.unwrap();
    let expired: Option<MfaChallengeRecord> = one_time::take(&store, "late", after).await.unwrap();
    assert!(expired.is_none());
}

/// Sign up the way a project does it: exchange the token and create the person in one transaction.
async fn sign_up(
    store: &PgAuthStore,
    pool: &PgPool,
    tenant_id: Uuid,
    token: &str,
    finishes: bool,
) -> AuthResult<Uuid> {
    let mut tx = pool.begin().await.unwrap();
    let created = store
        .db()
        .in_identity(&mut tx, async |module| {
            let address = redeem_address_proof(module, tenant_id, token, Utc::now()).await?;
            let customer = NewPerson {
                contacts: vec![NewContact::proved(address)],
                ..NewPerson::default()
            };
            let membership = NewMembership {
                tenant_id,
                requires_second_factor: false,
                role: None,
            };
            create_member(module, customer, membership, Utc::now()).await
        })
        .await;
    // Hold the row, so that another one has to wait for the outcome.
    tokio::time::sleep(Duration::from_millis(100)).await;
    if finishes {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    created.map(|member| member.person_id)
}

async fn prove(store: &PgAuthStore, tenant_id: Uuid, name: &str) -> String {
    let now = Utc::now();
    let proof = AddressProof::new(tenant_id, &email(name), now);
    let token = proof.token().to_owned();
    one_time::put(store, proof, now).await.unwrap();
    token
}

#[tokio::test]
async fn a_proved_address_makes_one_new_person() {
    let database = Database::with(&Target::reader()).await;
    let pool = database.pool(PROJECT_APP, 2).await;
    let store = database.connect_shared(&Target::reader(), &pool).await;
    let (shop, other) = (tenant(&store).await, tenant(&store).await);
    let token = prove(&store, shop, "new").await;
    let refused = |answer: &AuthResult<Uuid>| matches!(answer, Err(AuthError::AddressNotProved));

    // The password is checked against the address before the transaction. Reading uses nothing up.
    for _ in 0..2 {
        let seen = one_time::read_address_proof(&store, shop, &token, Utc::now()).await;
        assert_eq!(seen.unwrap(), email("new"));
    }
    let seen = one_time::read_address_proof(&store, other, &token, Utc::now()).await;
    assert!(matches!(seen, Err(AuthError::AddressNotProved)), "{seen:?}");
    let elsewhere = sign_up(&store, &pool, other, &token, true).await;
    assert!(refused(&elsewhere), "{elsewhere:?}");
    // The project had to give up after all, and nobody was created.
    sign_up(&store, &pool, shop, &token, false).await.unwrap();
    assert!(
        store
            .find_member_by_contact(shop, &email("new"))
            .await
            .unwrap()
            .is_none()
    );
    let created = sign_up(&store, &pool, shop, &token, true).await.unwrap();
    let found = store.find_member_by_contact(shop, &email("new")).await;
    assert_eq!(found.unwrap().map(|member| member.person_id), Some(created));
    let again = sign_up(&store, &pool, shop, &token, true).await;
    assert!(refused(&again), "{again:?}");
    let seen = one_time::read_address_proof(&store, shop, &token, Utc::now()).await;
    assert!(matches!(seen, Err(AuthError::AddressNotProved)), "{seen:?}");

    let now = Utc::now();
    let late = AddressProof::new(shop, &email("late"), now - ADDRESS_PROOF_TTL);
    let token = late.token().to_owned();
    one_time::put(&store, late, now - TimeDelta::minutes(1))
        .await
        .unwrap();
    let late = sign_up(&store, &pool, shop, &token, true).await;
    assert!(refused(&late), "{late:?}");
}

#[tokio::test]
async fn of_two_transactions_with_one_proof_one_creates_a_person() {
    let database = Database::with(&Target::reader()).await;
    let pool = database.pool(PROJECT_APP, 2).await;
    let store = database.connect_shared(&Target::reader(), &pool).await;
    let shop = tenant(&store).await;
    let token = prove(&store, shop, "new").await;
    let (first, second) = tokio::join!(
        sign_up(&store, &pool, shop, &token, true),
        sign_up(&store, &pool, shop, &token, true)
    );
    let refused = match (first, second) {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => err,
        both => panic!("{both:?}"),
    };
    assert!(
        matches!(refused, AuthError::AddressNotProved),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_is_accepted_once() {
    let database = Database::with(&Target::reader()).await;
    let stores = [server(&database, 8).await, server(&database, 8).await];
    let tasks: Vec<_> = (0..40)
        .map(|i| {
            let store = stores[i % 2].clone();
            tokio::spawn(async move {
                store
                    .use_once(ReplayGuard::SenderProof, "digest", 60)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut accepted = 0;
    for task in tasks {
        accepted += u32::from(task.await.unwrap());
    }
    assert_eq!(accepted, 1);
    // The same digest under another guard is another value.
    let other = stores[0]
        .use_once(ReplayGuard::TelegramAssertion, "digest", 1)
        .await;
    assert!(other.unwrap());
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let again = stores[0]
        .use_once(ReplayGuard::TelegramAssertion, "digest", 1)
        .await;
    assert!(again.unwrap(), "forgotten after its time");
}

/// The layer makes every write wait for the disk. A short count takes that back, a lasting one does
/// not.
#[tokio::test]
async fn only_short_counts_do_not_wait_for_the_disk() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 2).await;
    for (lasting, waits) in [(false, "off"), (true, "on")] {
        let mut tx = store.db().identity_write().await.unwrap();
        sqlx::query(TAKE)
            .bind("name")
            .bind(Some(60_i64))
            .bind(10_i64)
            .bind(lasting)
            .bind(2_i64)
            .execute(tx.conn())
            .await
            .unwrap();
        let used: String = sqlx::query_scalar("SELECT current_setting('synchronous_commit')")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(used, waits);
        tx.commit().await.unwrap();
    }
}

/// a project that rolls back its transaction does not give the attempts back.
#[tokio::test]
async fn a_rollback_of_the_project_does_not_return_attempts() {
    let database = Database::with(&Target::reader()).await;
    // The module works on the pool of the project, so it could join its transaction by mistake.
    let project = database.pool(PROJECT_APP, 2).await;
    let store = database.connect_shared(&Target::reader(), &project).await;
    let tenant_id = tenant(&store).await;
    let code = put_code(&store, tenant_id, "inside").await;
    let limit = Limit {
        max: 3,
        window_secs: Some(60),
    };
    let mut passed = 0;
    for _ in 0..20 {
        let mut transaction = project.begin().await.unwrap();
        sqlx::query("SELECT 1")
            .execute(&mut *transaction)
            .await
            .unwrap();
        if let Taken::Allowed { .. } = store.take(CountKey::recent("inside"), limit).await.unwrap()
        {
            passed += 1;
        }
        check(&store, "inside", "00000000").await;
        transaction.rollback().await.unwrap();
    }
    assert_eq!(passed, 3);
    assert!(
        !check(&store, "inside", &code).await,
        "the code has no attempts left"
    );
}

#[tokio::test]
async fn a_server_with_a_fast_clock_does_not_remove_the_codes_of_others() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 2).await;
    let tenant_id = tenant(&store).await;
    let user = store
        .create_person(person("reader"), Utc::now())
        .await
        .unwrap();
    let code = put_code(&store, tenant_id, "valid").await;
    let step = challenge(tenant_id, user.id, "valid");
    one_time::put(&store, step, Utc::now()).await.unwrap();

    let ahead = Utc::now() + TimeDelta::hours(1);
    let mut step = challenge(tenant_id, user.id, "ahead");
    step.expires_at = ahead + TimeDelta::minutes(5);
    one_time::put(&store, step, ahead).await.unwrap();
    let (mut other, _) = one_time_code(tenant_id, "ahead");
    other.expires_at = ahead + TimeDelta::minutes(5);
    store.put_code(other, ahead).await.unwrap();

    assert!(check(&store, "valid", &code).await);
    let step = one_time::take::<_, MfaChallengeRecord>(&store, "valid", Utc::now()).await;
    assert!(step.unwrap().is_some());
}

#[tokio::test]
async fn expired_rows_go_away_with_later_writes() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 2).await;
    let tenant_id = tenant(&store).await;
    let superuser = database.superuser().await;
    for sql in [
        "INSERT INTO auth_reader.attempt_counts
         SELECT 'old' || n, 1, now() - interval '1 hour' FROM generate_series(1, 50) n",
        "INSERT INTO auth_reader.used_once
         SELECT 'sender_proof', 'old' || n, now() - interval '1 hour' FROM generate_series(1, 50) n",
    ] {
        run(&superuser, sql).await;
    }
    run(
        &superuser,
        format!(
            "INSERT INTO auth_reader.one_time_values
             SELECT 'mfa_challenge', 'old' || n, '{tenant_id}', NULL, '{{}}', now() - interval '1 hour'
             FROM generate_series(1, 50) n"
        ),
    )
    .await;
    let user = store
        .create_person(person("reader"), Utc::now())
        .await
        .unwrap();
    let limit = Limit {
        max: 3,
        window_secs: Some(60),
    };
    for n in 0..25 {
        let name = format!("new{n}");
        store.take(CountKey::recent(&name), limit).await.unwrap();
        store
            .use_once(ReplayGuard::SenderProof, &name, 60)
            .await
            .unwrap();
        let record = challenge(tenant_id, user.id, &name);
        one_time::put(&store, record, Utc::now()).await.unwrap();
    }
    for table in ["attempt_counts", "used_once", "one_time_values"] {
        let sql = format!("SELECT count(*) FROM auth_reader.{table}");
        let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&superuser)
            .await
            .unwrap();
        assert_eq!(rows, 25, "{table}");
    }
}

#[derive(Clone, Default)]
struct RecordingMailSender {
    sent: Arc<Mutex<Vec<Mail>>>,
}

impl RecordingMailSender {
    fn sent(&self) -> Vec<Mail> {
        self.sent.lock().unwrap().clone()
    }

    fn code_of(&self, index: usize) -> String {
        let guard = self.sent.lock().unwrap();
        match guard[index].data.get("code") {
            Some(MailValue::Text(code)) => code.expose_secret().to_owned(),
            other => panic!("expected code in mail[{index}], got {other:?}"),
        }
    }
}

impl MailSender for RecordingMailSender {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        self.sent.lock().unwrap().push(mail.clone());
        Ok(())
    }
}

struct FailingMailSender;

impl MailSender for FailingMailSender {
    async fn send(&self, _mail: &Mail) -> Result<(), MailError> {
        Err(MailError::later(MailDelay::Unreachable))
    }
}

fn address_policy() -> AddressCodePolicy {
    AddressCodePolicy::new(SecretString::new(
        "secret-of-the-test-server-0123456789".to_owned(),
    ))
}

/// project draft and `address_validation` code commit or roll back atomically inside
/// one `sqlx::Transaction`, mail never leaves before commit or on rollback, idempotent replays
/// (sequential and concurrent) never send a second email, and rollback never restores failed OTP
/// guesses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_validation_in_project_tx_commits_rolls_back_and_deduplicates_idempotently() {
    let database = Database::with(&Target::reader()).await;
    let superuser = database.superuser().await;
    run(
        &superuser,
        "CREATE TABLE public.reader_draft (
             id UUID PRIMARY KEY,
             email TEXT NOT NULL,
             challenge_id TEXT NOT NULL,
             verified BOOLEAN NOT NULL DEFAULT FALSE
         );
         GRANT SELECT, INSERT, UPDATE, DELETE ON public.reader_draft TO project_app;",
    )
    .await;

    let pool = database.pool(PROJECT_APP, 10).await;
    let store = database.connect_shared(&Target::reader(), &pool).await;
    let library = tenant(&store).await;
    let branch = Uuid::now_v7();
    let now = Utc::now();
    store
        .put_places(
            ByServer,
            library,
            vec![PlaceSpec {
                id: branch,
                parent_id: library,
                kind: "branch".to_owned(),
                name: "Central Branch".to_owned(),
            }],
            now,
        )
        .await
        .unwrap();

    let mail = RecordingMailSender::default();
    let policy = address_policy();
    let reader_email = Email::parse("reader@northwind.example").unwrap();
    let lang: Language = "kk-KZ".parse().unwrap();

    // 1. Rollback: draft + code disappear together, 0 emails sent, idempotency key stays free.
    let draft_id = Uuid::now_v7();
    let mut tx = pool.begin().await.unwrap();
    let started_rb = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: Some(branch),
                    email: &reader_email,
                    language: Some(lang.clone()),
                    client_ip: "198.51.100.10",
                    idempotency_key: Some("draft-1"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    assert!(!started_rb.is_replay());
    assert!(started_rb.pending_mail().is_some());
    assert!(
        mail.sent().is_empty(),
        "mail must never be sent inside the transaction"
    );
    sqlx::query("INSERT INTO public.reader_draft (id, email, challenge_id) VALUES ($1, $2, $3)")
        .bind(draft_id)
        .bind(reader_email.key())
        .bind(&started_rb.challenge_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    drop(started_rb);

    let draft_count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.reader_draft")
        .fetch_one(&pool)
        .await
        .unwrap();
    let code_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.one_time_codes")
        .fetch_one(&superuser)
        .await
        .unwrap();
    assert_eq!(draft_count, 0);
    assert_eq!(code_count, 0);
    assert!(mail.sent().is_empty(), "rolled-back tx must send 0 emails");

    // 2. Commit with the same idempotency key succeeds and sends exactly 1 email after commit.
    let mut tx = pool.begin().await.unwrap();
    let started = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: Some(branch),
                    email: &reader_email,
                    language: Some(lang.clone()),
                    client_ip: "198.51.100.10",
                    idempotency_key: Some("draft-1"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    sqlx::query("INSERT INTO public.reader_draft (id, email, challenge_id) VALUES ($1, $2, $3)")
        .bind(draft_id)
        .bind(reader_email.key())
        .bind(&started.challenge_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(started.send_mail(&mail, &store, &store).await.unwrap());
    assert_eq!(mail.sent().len(), 1);
    let sent_mail = &mail.sent()[0];
    assert_eq!(sent_mail.kind, MailKind::ADDRESS_CODE);
    assert_eq!(sent_mail.place, MailPlace::root(library).child(branch));
    assert_eq!(sent_mail.language.as_ref(), Some(&lang));
    assert_eq!(sent_mail.recipient.expose(), reader_email.key());
    let otp = mail.code_of(0);

    // 3. Sequential idempotent replay returns the exact same challenge_id with mail: None.
    let mut tx = pool.begin().await.unwrap();
    let replayed = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: Some(branch),
                    email: &reader_email,
                    language: Some(lang.clone()),
                    client_ip: "198.51.100.10",
                    idempotency_key: Some("draft-1"),
                    now: now + TimeDelta::seconds(5),
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replayed.is_replay());
    assert_eq!(replayed.challenge_id, started.challenge_id);
    assert!(!replayed.send_mail(&mail, &store, &store).await.unwrap());
    assert_eq!(mail.sent().len(), 1, "replay must not send a second email");

    // Reusing the same idempotency key with a different email fails with Conflict.
    let other_email = Email::parse("other@northwind.example").unwrap();
    let mut tx = pool.begin().await.unwrap();
    let conflict = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: None,
                    email: &other_email,
                    language: None,
                    client_ip: "198.51.100.10",
                    idempotency_key: Some("draft-1"),
                    now: now + TimeDelta::seconds(6),
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(conflict, Err(AuthError::Conflict(_))),
        "{conflict:?}"
    );

    // 4. After initial delivery commits, concurrent 8-way replay with the same idempotency key
    //    returns the exact same challenge_id and sends 0 additional emails (total = 1).
    let concurrent_email = Email::parse("race@northwind.example").unwrap();
    let concurrent_mail = RecordingMailSender::default();
    let mut tx = pool.begin().await.unwrap();
    let initial_concurrent = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: None,
                    email: &concurrent_email,
                    language: None,
                    client_ip: "198.51.100.11",
                    idempotency_key: Some("draft-concurrent"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        initial_concurrent
            .send_mail(&concurrent_mail, &store, &store)
            .await
            .unwrap()
    );
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (pool, store, policy, email, mail) = (
                pool.clone(),
                store.clone(),
                policy.clone(),
                concurrent_email.clone(),
                concurrent_mail.clone(),
            );
            tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let res = store
                    .db()
                    .in_identity(&mut tx, async |module| {
                        start_address_validation(
                            module,
                            &store,
                            &policy,
                            &StartAddressCodeRequest {
                                tenant_id: library,
                                place_id: None,
                                email: &email,
                                language: None,
                                client_ip: "198.51.100.11",
                                idempotency_key: Some("draft-concurrent"),
                                now,
                            },
                        )
                        .await
                    })
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                let sent = res.send_mail(&mail, &store, &store).await.unwrap();
                (res.challenge_id, sent)
            })
        })
        .collect();
    let mut ids = Vec::new();
    let mut extra_sent = 0usize;
    for task in tasks {
        let (id, sent) = task.await.unwrap();
        ids.push(id);
        extra_sent += usize::from(sent);
    }
    assert_eq!(extra_sent, 0, "replays after delivery must send 0 emails");
    assert_eq!(concurrent_mail.sent().len(), 1);
    assert!(
        ids.iter().all(|id| id == &initial_concurrent.challenge_id),
        "{ids:?}"
    );

    // 5. Verify: wrong guesses decrement attempts permanently even when project tx rolls back!
    let guess_email = Email::parse("guess@northwind.example").unwrap();
    let guess_mail = RecordingMailSender::default();
    let mut tx = pool.begin().await.unwrap();
    let guess_started = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: None,
                    email: &guess_email,
                    language: None,
                    client_ip: "198.51.100.12",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    guess_started
        .send_mail(&guess_mail, &store, &store)
        .await
        .unwrap();
    let guess_right_code = guess_mail.code_of(0);
    let wrong_code = if guess_right_code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    for attempt in 0..CODE_ATTEMPTS {
        let mut tx = pool.begin().await.unwrap();
        let err = store
            .db()
            .in_identity(&mut tx, async |module| {
                verify_address_validation(
                    module,
                    &store,
                    &policy,
                    &VerifyAddressCodeRequest {
                        tenant_id: library,
                        challenge_id: &guess_started.challenge_id,
                        code: wrong_code,
                        email: &guess_email,
                        client_ip: "198.51.100.12",
                        now,
                    },
                )
                .await
            })
            .await;
        tx.rollback().await.unwrap();
        assert!(
            matches!(err, Err(AuthError::InvalidEmailOtp)),
            "attempt {attempt}: {err:?}"
        );
    }
    // 6th attempt with the RIGHT code must still fail because attempts were exhausted.
    let mut tx = pool.begin().await.unwrap();
    let exhausted = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: library,
                    challenge_id: &guess_started.challenge_id,
                    code: &guess_right_code,
                    email: &guess_email,
                    client_ip: "198.51.100.12",
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(exhausted, Err(AuthError::InvalidEmailOtp)),
        "exhausted code must refuse even right OTP: {exhausted:?}"
    );

    // 6. Verify right code + project rollback permanently consumes the OTP (cannot resurrect!)
    //    while rolling back both the draft update and the AddressProof. A fresh code then commits
    //    atomically with redeeming the AddressProof, creating the member, and marking the draft.
    let mut tx = pool.begin().await.unwrap();
    let verified_rb = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: library,
                    challenge_id: &started.challenge_id,
                    code: &otp,
                    email: &reader_email,
                    client_ip: "198.51.100.10",
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    let rolled_back_proof = verified_rb.address_proof().unwrap().to_owned();
    sqlx::query("UPDATE public.reader_draft SET verified = TRUE WHERE id = $1")
        .bind(draft_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    // Neither draft nor AddressProof committed, AND the consumed OTP must NOT resurrect.
    let draft_verified: bool =
        sqlx::query_scalar("SELECT verified FROM public.reader_draft WHERE id = $1")
            .bind(draft_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!draft_verified);
    let read_rb = one_time::read_address_proof(&store, library, &rolled_back_proof, now).await;
    assert!(matches!(read_rb, Err(AuthError::AddressNotProved)));

    let mut tx = pool.begin().await.unwrap();
    let resurrected = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: library,
                    challenge_id: &started.challenge_id,
                    code: &otp,
                    email: &reader_email,
                    client_ip: "198.51.100.10",
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(resurrected, Err(AuthError::InvalidEmailOtp)),
        "rollback must never resurrect a consumed OTP: {resurrected:?}"
    );

    // Issue a fresh code, verify it, redeem the proof, create member, and mark draft verified atomically.
    let mut tx = pool.begin().await.unwrap();
    let started_2 = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: library,
                    place_id: Some(branch),
                    email: &reader_email,
                    language: Some(lang.clone()),
                    client_ip: "198.51.100.10",
                    idempotency_key: Some("draft-2"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(started_2.send_mail(&mail, &store, &store).await.unwrap());
    let otp_2 = mail.code_of(1);

    let mut tx = pool.begin().await.unwrap();
    let member = store
        .db()
        .in_identity(&mut tx, async |module| {
            let verified = verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: library,
                    challenge_id: &started_2.challenge_id,
                    code: &otp_2,
                    email: &reader_email,
                    client_ip: "198.51.100.10",
                    now,
                },
            )
            .await?;
            let proof_token = verified
                .address_proof()
                .ok_or(AuthError::AddressNotProved)?
                .to_owned();
            let proved = redeem_address_proof(module, library, &proof_token, now).await?;
            create_member(
                module,
                NewPerson {
                    contacts: vec![NewContact::proved(proved)],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: library,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
        })
        .await
        .unwrap();
    sqlx::query("UPDATE public.reader_draft SET verified = TRUE WHERE id = $1")
        .bind(draft_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let draft_verified: bool =
        sqlx::query_scalar("SELECT verified FROM public.reader_draft WHERE id = $1")
            .bind(draft_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(draft_verified);
    assert_eq!(
        store
            .find_member_by_contact(library, &Contact::from(reader_email.clone()))
            .await
            .unwrap()
            .map(|m| m.person_id),
        Some(member.person_id)
    );

    // Reusing the already-spent code fails.
    let mut tx = pool.begin().await.unwrap();
    let reuse = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: library,
                    challenge_id: &started_2.challenge_id,
                    code: &otp_2,
                    email: &reader_email,
                    client_ip: "198.51.100.10",
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(reuse, Err(AuthError::InvalidEmailOtp)),
        "{reuse:?}"
    );
}

/// transactional `address_validation` enforces `sign_in_rules`, `tells_unknown_address`,
/// `network_failures`, per-network email limits, expiry, email/tenant binding, and audit log entries.
#[tokio::test]
async fn address_validation_tx_enforces_limits_expiry_and_tells_unknown_address() {
    let database = Database::with(&Target::reader()).await;
    let pool = database.pool(PROJECT_APP, 4).await;
    let store = database.connect_shared(&Target::reader(), &pool).await;
    let (org_a, org_b) = (tenant(&store).await, tenant(&store).await);
    let now = Utc::now();

    let alice_email = Email::parse("alice@northwind.example").unwrap();
    let bob_email = Email::parse("bob@northwind.example").unwrap();
    let eve_email = Email::parse("eve@northwind.example").unwrap();
    let unverified_email = Email::parse("unverified@northwind.example").unwrap();

    // Active member Alice in org_a, suspended Bob in org_a, active Eve in org_b, unverified contact on Alice.
    let mut tx = store.db().identity_write().await.unwrap();
    let alice = create_member(
        &mut tx,
        NewPerson {
            contacts: vec![NewContact::imported(
                Contact::from(alice_email.clone()),
                now,
            )],
            ..NewPerson::default()
        },
        NewMembership {
            tenant_id: org_a,
            requires_second_factor: false,
            role: None,
        },
        now,
    )
    .await
    .unwrap();
    let bob = create_member(
        &mut tx,
        NewPerson {
            contacts: vec![NewContact::imported(Contact::from(bob_email.clone()), now)],
            ..NewPerson::default()
        },
        NewMembership {
            tenant_id: org_a,
            requires_second_factor: false,
            role: None,
        },
        now,
    )
    .await
    .unwrap();
    create_member(
        &mut tx,
        NewPerson {
            contacts: vec![NewContact::imported(Contact::from(eve_email.clone()), now)],
            ..NewPerson::default()
        },
        NewMembership {
            tenant_id: org_b,
            requires_second_factor: false,
            role: None,
        },
        now,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    store
        .suspend_member(ByServer, org_a, bob.membership_id, now)
        .await
        .unwrap();
    store
        .add_contact(
            alice.person_id,
            &Contact::from(unverified_email.clone()),
            now,
        )
        .await
        .unwrap();

    let mail = RecordingMailSender::default();

    // 1. Email disabled in SignInRules -> WayTurnedOff.
    let no_email_policy = address_policy().with_sign_in_rules(SignInRules {
        addresses: vec![ContactKind::Phone],
        ..SignInRules::default()
    });
    let mut tx = pool.begin().await.unwrap();
    let err = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &no_email_policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: None,
                    email: &alice_email,
                    language: None,
                    client_ip: "198.51.100.20",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(err, Err(AuthError::WayTurnedOff)), "{err:?}");

    // 2. Unknown tenant -> InvalidCredentials; unknown/foreign place -> NotFound.
    let policy = address_policy();
    let mut tx = pool.begin().await.unwrap();
    let unknown_org = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: Uuid::now_v7(),
                    place_id: None,
                    email: &alice_email,
                    language: None,
                    client_ip: "198.51.100.21",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(unknown_org, Err(AuthError::InvalidCredentials)));

    let mut tx = pool.begin().await.unwrap();
    let foreign_place = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: Some(org_b),
                    email: &alice_email,
                    language: None,
                    client_ip: "198.51.100.21",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(foreign_place, Err(AuthError::NotFound(_))));

    // 3. Default `tells_unknown_address = false`: active member Alice still starts and verifies as ExistingAccount.
    let mut tx = pool.begin().await.unwrap();
    let alice_started = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: None,
                    email: &alice_email,
                    language: None,
                    client_ip: "198.51.100.22",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    alice_started
        .send_mail(&mail, &store, &store)
        .await
        .unwrap();
    let alice_otp = mail.code_of(0);

    // Wrong email and wrong tenant must fail without consuming the code.
    let mut tx = pool.begin().await.unwrap();
    let wrong_email = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: org_a,
                    challenge_id: &alice_started.challenge_id,
                    code: &alice_otp,
                    email: &bob_email,
                    client_ip: "198.51.100.22",
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(wrong_email, Err(AuthError::InvalidEmailOtp)));

    let mut tx = pool.begin().await.unwrap();
    let wrong_org = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: org_b,
                    challenge_id: &alice_started.challenge_id,
                    code: &alice_otp,
                    email: &alice_email,
                    client_ip: "198.51.100.22",
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(wrong_org, Err(AuthError::InvalidEmailOtp)));

    // Expired timestamp fails with InvalidEmailOtp.
    let mut tx = pool.begin().await.unwrap();
    let expired = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: org_a,
                    challenge_id: &alice_started.challenge_id,
                    code: &alice_otp,
                    email: &alice_email,
                    client_ip: "198.51.100.22",
                    now: now + EMAIL_CODE_TTL,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(expired, Err(AuthError::InvalidEmailOtp)));

    // Valid verification for existing member Alice returns VerifiedAddressCode::ExistingAccount.
    let mut tx = pool.begin().await.unwrap();
    let alice_verified = store
        .db()
        .in_identity(&mut tx, async |module| {
            verify_address_validation(
                module,
                &store,
                &policy,
                &VerifyAddressCodeRequest {
                    tenant_id: org_a,
                    challenge_id: &alice_started.challenge_id,
                    code: &alice_otp,
                    email: &alice_email,
                    client_ip: "198.51.100.22",
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(alice_verified, VerifiedAddressCode::ExistingAccount);
    assert!(alice_verified.is_existing_account());
    assert!(alice_verified.address_proof().is_none());

    // 4. `tells_unknown_address = true` with tight network_failures (2): active member in org_a
    //    returns ExistingAccount twice then RateLimited; suspended, other-org, unverified, and new succeed.
    let open_policy = address_policy()
        .with_people_rules(PeopleRules {
            tells_unknown_address: true,
            ..PeopleRules::default()
        })
        .with_network_failures(RateLimitPolicy::new(2, 900).unwrap());

    for probe in 0..2 {
        let mut tx = pool.begin().await.unwrap();
        let err = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &open_policy,
                    &StartAddressCodeRequest {
                        tenant_id: org_a,
                        place_id: None,
                        email: &alice_email,
                        language: None,
                        client_ip: "198.51.100.30",
                        idempotency_key: None,
                        now,
                    },
                )
                .await
            })
            .await;
        tx.rollback().await.unwrap();
        assert!(
            matches!(err, Err(AuthError::ExistingAccount)),
            "probe {probe}: {err:?}"
        );
    }
    let mut tx = pool.begin().await.unwrap();
    let rate_limited = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &open_policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: None,
                    email: &alice_email,
                    language: None,
                    client_ip: "198.51.100.30",
                    idempotency_key: None,
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(rate_limited, Err(AuthError::RateLimited { .. })),
        "3rd probe must hit network_failures: {rate_limited:?}"
    );

    let fresh_email = Email::parse("brandnew@northwind.example").unwrap();
    for allowed in [&bob_email, &eve_email, &unverified_email, &fresh_email] {
        let mut tx = pool.begin().await.unwrap();
        let ok = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &open_policy,
                    &StartAddressCodeRequest {
                        tenant_id: org_a,
                        place_id: None,
                        email: allowed,
                        language: None,
                        client_ip: "198.51.100.31",
                        idempotency_key: None,
                        now,
                    },
                )
                .await
            })
            .await;
        tx.commit().await.unwrap();
        assert!(ok.is_ok(), "allowed={}: {ok:?}", allowed.key());
    }

    // 5. Email-send limit (3 per 15m per IP+email) refuses 4th fresh start, while replaying an
    //    earlier committed idempotency key still succeeds with mail: None!
    let capped_email = Email::parse("capped@northwind.example").unwrap();
    let mut first_id = String::new();
    for i in 0..3 {
        let key = format!("cap-{i}");
        let mut tx = pool.begin().await.unwrap();
        let res = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org_a,
                        place_id: None,
                        email: &capped_email,
                        language: None,
                        client_ip: "198.51.100.32",
                        idempotency_key: Some(&key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(res.send_mail(&mail, &store, &store).await.unwrap());
        if i == 0 {
            first_id = res.challenge_id.clone();
        }
        assert!(!res.is_replay());
    }
    let mut tx = pool.begin().await.unwrap();
    let fourth = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: None,
                    email: &capped_email,
                    language: None,
                    client_ip: "198.51.100.32",
                    idempotency_key: Some("cap-3"),
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(fourth, Err(AuthError::RateLimited { .. })));

    let mut tx = pool.begin().await.unwrap();
    let replay_under_cap = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org_a,
                    place_id: None,
                    email: &capped_email,
                    language: None,
                    client_ip: "198.51.100.32",
                    idempotency_key: Some("cap-0"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replay_under_cap.is_replay());
    assert_eq!(replay_under_cap.challenge_id, first_id);

    // 6. Audit log captured issued, verified, and rate_limited entries.
    store.settle_refusals().await;
    let audit = store
        .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let actions: Vec<&str> = audit.iter().map(|entry| entry.action.as_str()).collect();
    assert!(actions.contains(&"auth.email_otp_issued"), "{actions:?}");
    assert!(actions.contains(&"auth.email_otp_verified"), "{actions:?}");
    assert!(actions.contains(&"auth.rate_limited"), "{actions:?}");
}

/// Address validation regressions:
/// - 4 rolled-back `start_address_validation` calls do not burn `email_code_network`
///   (3/15m), so the 5th committed call succeeds and sends mail.
/// - SMTP error OR dropping `StartedAddressCode` without calling `send_mail` leaves
///   `delivered = false`, so retrying the same `idempotency_key` issues a fresh code (`mail: Some`)
///   and only replays `mail: None` after actual delivery succeeds.
/// - `max_connections = 1` on BOTH `AuthPools::shared_login` and `AuthPools::separate`
///   never pool-deadlocks when holding `db.identity_write()` across `start_address_validation` and
///   `verify_address_validation` (with `PgAuthStore` as `AttemptStore`).
/// - concurrent valid OTP verifications let strictly 1 succeed without row-lock
///   inversion or deadlock on `one_time_codes`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_validation_tx_hardening_rollback_limits_delivery_retry_and_single_conn_pool() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let policy = address_policy();
    let now = Utc::now();

    // 1. max_connections = 1 on AuthPools::shared_login + owned identity_write()!
    let shared_one = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&database.options(PROJECT_APP), 1)
            .with_acquire_timeout(Duration::from_secs(2)),
        target.catalog.clone(),
    )
    .await
    .unwrap();
    let shared_store = PgAuthStore::new(shared_one);
    let org = tenant(&shared_store).await;
    let mail = RecordingMailSender::default();

    let pool1_email = Email::parse("pool-one-shared@northwind.example").unwrap();
    let mut tx = shared_store.db().identity_write().await.unwrap();
    let started_p1 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &pool1_email,
            language: None,
            client_ip: "198.51.100.70",
            idempotency_key: Some("pool-1-shared"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        started_p1
            .send_mail(&mail, &shared_store, &shared_store)
            .await
            .unwrap()
    );
    let otp_p1 = mail.code_of(0);
    let wrong_p1 = if otp_p1 == "00000000" {
        "11111111"
    } else {
        "00000000"
    };

    // Wrong guess + valid verification while holding the ONLY slot of SharedLogin(1)!
    let mut tx = shared_store.db().identity_write().await.unwrap();
    let wrong = verify_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: org,
            challenge_id: &started_p1.challenge_id,
            code: wrong_p1,
            email: &pool1_email,
            client_ip: "198.51.100.70",
            now,
        },
    )
    .await;
    assert!(matches!(wrong, Err(AuthError::InvalidEmailOtp)));
    let verified = verify_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: org,
            challenge_id: &started_p1.challenge_id,
            code: &otp_p1,
            email: &pool1_email,
            client_ip: "198.51.100.70",
            now,
        },
    )
    .await
    .unwrap();
    assert!(verified.address_proof().is_some());
    tx.commit().await.unwrap();

    // Also verify max_connections = 1 on AuthPools::separate!
    let sep_one = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        database
            .separate(READER_APP, 1, READER_APP_IDENTITY, 1)
            .with_acquire_timeout(Duration::from_secs(2)),
        target.catalog.clone(),
    )
    .await
    .unwrap();
    let sep_store = PgAuthStore::new(sep_one);
    let sep_email = Email::parse("pool-one-sep@northwind.example").unwrap();
    let mut tx = sep_store.db().identity_write().await.unwrap();
    let started_sep = start_address_validation(
        &mut tx,
        &sep_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &sep_email,
            language: None,
            client_ip: "198.51.100.71",
            idempotency_key: Some("pool-1-sep"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        started_sep
            .send_mail(&mail, &sep_store, &sep_store)
            .await
            .unwrap()
    );
    let otp_sep = mail.code_of(1);
    let mut tx = sep_store.db().identity_write().await.unwrap();
    let verified_sep = verify_address_validation(
        &mut tx,
        &sep_store,
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: org,
            challenge_id: &started_sep.challenge_id,
            code: &otp_sep,
            email: &sep_email,
            client_ip: "198.51.100.71",
            now,
        },
    )
    .await
    .unwrap();
    assert!(verified_sep.address_proof().is_some());
    tx.commit().await.unwrap();
    sep_store.close().await;

    // 2. 4 consecutive rollbacks of start_address_validation without sending mail do
    //    NOT burn `email_code_network` (3/15m); the 5th committed call succeeds and sends mail.
    let rb_email = Email::parse("rollbacks-no-burn@northwind.example").unwrap();
    for attempt in 0..4 {
        let mut tx = shared_store.db().identity_write().await.unwrap();
        let started = start_address_validation(
            &mut tx,
            &shared_store,
            &policy,
            &StartAddressCodeRequest {
                tenant_id: org,
                place_id: None,
                email: &rb_email,
                language: None,
                client_ip: "198.51.100.72",
                idempotency_key: Some("rb-no-burn"),
                now,
            },
        )
        .await
        .unwrap_or_else(|err| panic!("rollback attempt {attempt} failed: {err:?}"));
        tx.rollback().await.unwrap();
        // Attempting send_mail after rollback fails closed and sends zero mail.
        let after_rb = started.send_mail(&mail, &shared_store, &shared_store).await;
        assert!(
            matches!(after_rb, Err(AuthError::Conflict(_))),
            "send_mail after rollback must fail closed: {after_rb:?}"
        );
    }
    let mut tx = shared_store.db().identity_write().await.unwrap();
    let fifth = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &rb_email,
            language: None,
            client_ip: "198.51.100.72",
            idempotency_key: Some("rb-no-burn"),
            now,
        },
    )
    .await
    .expect("5th call after 4 rollbacks must not hit false RateLimited");
    tx.commit().await.unwrap();
    assert!(
        fifth
            .send_mail(&mail, &shared_store, &shared_store)
            .await
            .unwrap()
    );

    // 3. (SMTP error): commit + SMTP failure leaves delivered = false and gives back
    //    rate-limit slots; retrying the same idempotency_key returns mail: Some(...), and once
    //    delivered, a further replay returns mail: None with the delivered challenge_id.
    let smtp_email = Email::parse("smtp-retry@northwind.example").unwrap();
    let smtp_mail = RecordingMailSender::default();
    let mut tx = shared_store.db().identity_write().await.unwrap();
    let smtp_1 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &smtp_email,
            language: None,
            client_ip: "198.51.100.73",
            idempotency_key: Some("idem-smtp-fail"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let smtp_err = smtp_1
        .send_mail(&FailingMailSender, &shared_store, &shared_store)
        .await;
    assert!(
        matches!(smtp_err, Err(AuthError::StoreUnavailable(_))),
        "{smtp_err:?}"
    );

    let mut tx = shared_store.db().identity_write().await.unwrap();
    let smtp_2 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &smtp_email,
            language: None,
            client_ip: "198.51.100.73",
            idempotency_key: Some("idem-smtp-fail"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        smtp_2.mail.is_some(),
        "retry after SMTP failure must return mail: Some"
    );
    assert_ne!(smtp_2.challenge_id, smtp_1.challenge_id);
    assert!(
        smtp_2
            .send_mail(&smtp_mail, &shared_store, &shared_store)
            .await
            .unwrap()
    );
    assert_eq!(smtp_mail.sent().len(), 1);

    let mut tx = shared_store.db().identity_write().await.unwrap();
    let smtp_3 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &smtp_email,
            language: None,
            client_ip: "198.51.100.73",
            idempotency_key: Some("idem-smtp-fail"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(smtp_3.is_replay());
    assert_eq!(smtp_3.challenge_id, smtp_2.challenge_id);
    assert!(
        !smtp_3
            .send_mail(&smtp_mail, &shared_store, &shared_store)
            .await
            .unwrap()
    );
    assert_eq!(smtp_mail.sent().len(), 1);

    // 4. (process crash / drop without send_mail): commit + drop leaves delivered = false;
    //    retry with same idempotency_key issues fresh mail: Some(...), delivers, and replays mail: None.
    let drop_email = Email::parse("drop-retry@northwind.example").unwrap();
    let drop_mail = RecordingMailSender::default();
    let mut tx = shared_store.db().identity_write().await.unwrap();
    let dropped_1 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &drop_email,
            language: None,
            client_ip: "198.51.100.74",
            idempotency_key: Some("idem-drop-crash"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let dropped_id = dropped_1.challenge_id.clone();
    drop(dropped_1);

    let mut tx = shared_store.db().identity_write().await.unwrap();
    let dropped_2 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &drop_email,
            language: None,
            client_ip: "198.51.100.74",
            idempotency_key: Some("idem-drop-crash"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        dropped_2.mail.is_some(),
        "retry after drop without send_mail must return mail: Some"
    );
    assert_ne!(dropped_2.challenge_id, dropped_id);
    assert!(
        dropped_2
            .send_mail(&drop_mail, &shared_store, &shared_store)
            .await
            .unwrap()
    );
    let drop_otp = drop_mail.code_of(0);

    let mut tx = shared_store.db().identity_write().await.unwrap();
    let dropped_3 = start_address_validation(
        &mut tx,
        &shared_store,
        &policy,
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email: &drop_email,
            language: None,
            client_ip: "198.51.100.74",
            idempotency_key: Some("idem-drop-crash"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(dropped_3.is_replay());
    assert_eq!(dropped_3.challenge_id, dropped_2.challenge_id);

    // 5. concurrent valid OTP verifications across 4 project transactions let
    //    strictly 1 succeed and 3 receive InvalidEmailOtp, with zero deadlocks.
    let project_pool = database.pool(PROJECT_APP, 6).await;
    let multi_store = database.connect_shared(&target, &project_pool).await;
    let race_tasks: Vec<_> = (0..4)
        .map(|_| {
            let (pool, store, policy, email, cid, code) = (
                project_pool.clone(),
                multi_store.clone(),
                policy.clone(),
                drop_email.clone(),
                dropped_2.challenge_id.clone(),
                drop_otp.clone(),
            );
            tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let res = store
                    .db()
                    .in_identity(&mut tx, async |module| {
                        verify_address_validation(
                            module,
                            &store,
                            &policy,
                            &VerifyAddressCodeRequest {
                                tenant_id: org,
                                challenge_id: &cid,
                                code: &code,
                                email: &email,
                                client_ip: "198.51.100.74",
                                now,
                            },
                        )
                        .await
                    })
                    .await;
                if res.is_ok() {
                    tx.commit().await.unwrap();
                } else {
                    tx.rollback().await.unwrap();
                }
                res
            })
        })
        .collect();
    let mut ok_count = 0usize;
    let mut invalid_count = 0usize;
    for task in race_tasks {
        match task.await.unwrap() {
            Ok(VerifiedAddressCode::NewAddress { .. }) => ok_count += 1,
            Err(AuthError::InvalidEmailOtp) => invalid_count += 1,
            other => panic!("unexpected concurrent verify outcome: {other:?}"),
        }
    }
    assert_eq!(ok_count, 1, "strictly one concurrent verification may win");
    assert_eq!(invalid_count, 3);

    multi_store.close().await;
    shared_store.close().await;
}

async fn assert_send_counts(store: &PgAuthStore, email: &Email, ip: &str, used: u32) {
    for (bucket, policy) in stranger_email_code_limits(&email_target_hash(email), ip) {
        let mut limit = Limit::from(policy);
        // A peek at the cap only says "refused". Read the exact count without taking a slot.
        limit.max = u32::MAX;
        assert_eq!(
            store.peek(CountKey::recent(&bucket), limit).await.unwrap(),
            Taken::Allowed { used }
        );
    }
}

async fn committed_mail(
    store: &PgAuthStore,
    org: Uuid,
    email: &Email,
    key: Option<&str>,
) -> StartedAddressCode {
    let mut tx = store.db().identity_write().await.unwrap();
    let started = start_address_validation(
        &mut tx,
        store,
        &address_policy(),
        &StartAddressCodeRequest {
            tenant_id: org,
            place_id: None,
            email,
            language: None,
            client_ip: "192.0.2.1",
            idempotency_key: key,
            now: Utc::now(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    started
}

#[tokio::test]
async fn address_validation_worker_checks_limits_before_handoff() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let mailer = RecordingMailSender::default();
    let email = Email::parse("limit@example.org").unwrap();
    let mut jobs = Vec::new();
    for _ in 0..4 {
        jobs.push(committed_mail(&store, org, &email, None).await);
    }
    let mut tasks = Vec::new();
    for mut job in jobs {
        let pending = job.take_mail().unwrap();
        let store = store.clone();
        let mailer = mailer.clone();
        tasks.push(tokio::spawn(async move {
            pending.send(&mailer, &store, &store).await
        }));
    }
    let mut refused = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(true) => (),
            Err(AuthError::RateLimited { .. }) => refused += 1,
            other => panic!("unexpected send result {other:?}"),
        }
    }
    assert_eq!(refused, 1);
    assert_eq!(mailer.sent().len(), 3);
    assert_send_counts(&store, &email, "192.0.2.1", 3).await;
}

#[tokio::test]
async fn address_validation_worker_skips_superseded_and_repeated_mail() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let mailer = RecordingMailSender::default();
    let email = Email::parse("retry@example.org").unwrap();
    let first = committed_mail(&store, org, &email, Some("draft")).await;
    let second = committed_mail(&store, org, &email, Some("draft")).await;
    for (job, sent) in [(&first, false), (&second, true), (&second, false)] {
        let pending = job.pending_mail().unwrap();
        assert_eq!(pending.send(&mailer, &store, &store).await.unwrap(), sent);
    }
    assert_eq!(mailer.sent().len(), 1);
    assert_send_counts(&store, &email, "192.0.2.1", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_validation_worker_counts_every_send_during_concurrent_restarts() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let email = Email::parse("restart@example.org").unwrap();
    let worker = RecordingMailSender::default();
    let start_and_send = async || {
        let job = committed_mail(&store, org, &email, Some("draft")).await;
        let sent = job.send_mail(&worker, &store, &store).await.unwrap();
        sent.then_some(job.challenge_id)
    };
    let (a, b, c) = tokio::join!(start_and_send(), start_and_send(), start_and_send());
    let sent = [a, b, c].into_iter().flatten().collect::<Vec<_>>();
    let replay = committed_mail(&store, org, &email, Some("draft")).await;
    assert!(replay.is_replay());
    assert_eq!(
        sent.iter().filter(|id| **id == replay.challenge_id).count(),
        1
    );
    assert_eq!(worker.sent().len(), sent.len());
    assert_send_counts(
        &store,
        &email,
        "192.0.2.1",
        u32::try_from(sent.len()).unwrap(),
    )
    .await;
}

#[tokio::test]
async fn address_validation_worker_prevents_duplicate_in_flight() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let email = Email::parse("race@example.org").unwrap();
    for (key, used) in [(Some("draft"), 1), (None, 2)] {
        let first = committed_mail(&store, org, &email, key).await;
        let copy = first.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let sender = BarrierMailSender {
            entered: entered.clone(),
            release: release.clone(),
        };
        let slow_store = store.clone();
        let slow =
            tokio::spawn(async move { first.send_mail(&sender, &slow_store, &slow_store).await });
        tokio::time::timeout(Duration::from_secs(10), entered.notified())
            .await
            .unwrap();
        assert_send_counts(&store, &email, "192.0.2.1", used).await;
        let other = RecordingMailSender::default();
        let duplicate = copy.send_mail(&other, &store, &store).await.unwrap();
        release.notify_one();
        assert!(slow.await.unwrap().unwrap());
        assert!(!duplicate);
        assert!(!copy.send_mail(&other, &store, &store).await.unwrap());
        assert!(other.sent().is_empty());
    }
}

#[tokio::test]
async fn address_validation_worker_retries_after_failure_without_double_charge() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let email = Email::parse("failed@example.org").unwrap();
    let job = committed_mail(&store, org, &email, Some("draft")).await;
    let pending = job.pending_mail().unwrap();
    assert!(
        pending
            .send(&FailingMailSender, &store, &store)
            .await
            .is_err()
    );
    let mailer = RecordingMailSender::default();
    assert!(pending.send(&mailer, &store, &store).await.unwrap());
    assert_eq!(mailer.sent().len(), 1);
    assert_eq!(mailer.sent()[0].id, pending.mail_id());
    assert_send_counts(&store, &email, "192.0.2.1", 1).await;
}

#[tokio::test]
async fn address_validation_worker_refunds_only_before_handoff_on_store_error() {
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, 8).await;
    let org = tenant(&store).await;
    let email = Email::parse("store-error@example.org").unwrap();
    let job = committed_mail(&store, org, &email, None).await;
    let worker = RecordingMailSender::default();
    let admin = database.superuser().await;
    let limits = stranger_email_code_limits(&email_target_hash(&email), "192.0.2.1");

    // Reject the second take after the first bucket has been charged.
    let (second, policy) = &limits[1];
    store
        .take(CountKey::recent(second), Limit::from(*policy))
        .await
        .unwrap();
    run(
        &admin,
        "ALTER TABLE auth_reader.attempt_counts ADD CONSTRAINT fail_second CHECK (used < 2)",
    )
    .await;
    assert!(job.send_mail(&worker, &store, &store).await.is_err());
    assert!(worker.sent().is_empty());
    for (bucket, limit) in &limits {
        let used = u32::from(bucket == second);
        assert_eq!(
            store
                .peek(CountKey::recent(bucket), Limit::from(*limit))
                .await
                .unwrap(),
            Taken::Allowed { used }
        );
    }
    run(
        &admin,
        "ALTER TABLE auth_reader.attempt_counts DROP CONSTRAINT fail_second",
    )
    .await;
    store.clear(CountKey::recent(second)).await.unwrap();

    // Reject first the claim, then the acknowledgement. Only the latter has sent mail.
    for (column, used) in [("sending", 0), ("delivered", 1)] {
        run(
            &admin,
            format!(
                "ALTER TABLE auth_reader.one_time_values ADD CONSTRAINT fail_cas
             CHECK ((payload ->> '{column}')::boolean IS NOT TRUE)"
            ),
        )
        .await;
        assert!(job.send_mail(&worker, &store, &store).await.is_err());
        run(
            &admin,
            "ALTER TABLE auth_reader.one_time_values DROP CONSTRAINT fail_cas",
        )
        .await;
        assert_eq!(worker.sent().len(), used as usize);
        assert_send_counts(&store, &email, "192.0.2.1", used).await;
    }
    assert!(!job.send_mail(&worker, &store, &store).await.unwrap());
    assert_eq!(worker.sent().len(), 1);
}

struct BarrierMailSender {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl MailSender for BarrierMailSender {
    async fn send(&self, _mail: &Mail) -> Result<(), MailError> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok(())
    }
}

/// Verifies worker rate-limit enforcement, no double-charge
/// in `send()`, rollback fail-closed behavior, atomic CAS against stale retries/slow SMTP, and
/// concurrent retries on one idempotency key against real PostgreSQL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_validation_worker_enforces_send_limits_and_cas() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let pool = database.pool(PROJECT_APP, 10).await;
    let store = database.connect_shared(&target, &pool).await;
    let org = tenant(&store).await;
    let policy = address_policy();
    let now = Utc::now();

    let worker = RecordingMailSender::default();
    // 1. Worker delivery with an idempotency key must consume
    //    the same 3 send limits as `send()`, skip duplicate jobs, and hit RateLimited on 4th start.
    let oob_email = Email::parse("oob-limits@northwind.example").unwrap();
    let mut first_oob_id = String::new();
    for i in 0..3 {
        let key = format!("oob-{i}");
        let mut tx = pool.begin().await.unwrap();
        let started = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &oob_email,
                        language: None,
                        client_ip: "198.51.100.80",
                        idempotency_key: Some(&key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if i == 0 {
            first_oob_id = started.challenge_id.clone();
        }
        let pending = started.pending_mail().unwrap();
        assert!(pending.send(&worker, &store, &store).await.unwrap());
        // Duplicate send must return Ok(false) and must NOT consume an extra slot.
        assert!(!pending.send(&worker, &store, &store).await.unwrap());
    }

    assert_eq!(worker.sent().len(), 3);
    assert!(
        worker
            .sent()
            .iter()
            .all(|mail| mail.kind == MailKind::ADDRESS_CODE)
    );
    let mut tx = pool.begin().await.unwrap();
    let fourth = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &oob_email,
                    language: None,
                    client_ip: "198.51.100.80",
                    idempotency_key: Some("oob-3"),
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(fourth, Err(AuthError::RateLimited { .. })),
        "out-of-band path must hit RateLimited on 4th start: {fourth:?}"
    );

    // Replaying an already-delivered out-of-band key still succeeds under the cap.
    let mut tx = pool.begin().await.unwrap();
    let replayed_oob = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &oob_email,
                    language: None,
                    client_ip: "198.51.100.80",
                    idempotency_key: Some("oob-0"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replayed_oob.is_replay());
    assert_eq!(replayed_oob.challenge_id, first_oob_id);

    // 2. Out-of-band delivery WITHOUT idempotency key also charges send limits and enforces cap
    //    even across pre-started codes.
    let no_idem_email = Email::parse("oob-noidem@northwind.example").unwrap();
    let mut prestarted = Vec::new();
    for _ in 0..4 {
        let mut tx = pool.begin().await.unwrap();
        let started = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &no_idem_email,
                        language: None,
                        client_ip: "198.51.100.81",
                        idempotency_key: None,
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        prestarted.push(started);
    }
    for started in prestarted.iter().take(3) {
        assert!(
            started
                .pending_mail()
                .unwrap()
                .send(&worker, &store, &store)
                .await
                .unwrap()
        );
    }
    let fourth_mark = prestarted[3]
        .pending_mail()
        .unwrap()
        .send(&worker, &store, &store)
        .await;
    assert!(
        matches!(fourth_mark, Err(AuthError::RateLimited { .. })),
        "4th out-of-band send without idempotency key must hit RateLimited: {fourth_mark:?}"
    );

    // 3. `send_mail` must NOT double-charge limits (all 3 sends succeed; 4th hits RateLimited).
    let send_email = Email::parse("send-nodouble@northwind.example").unwrap();
    let send_mailer = RecordingMailSender::default();
    for i in 0..3 {
        let key = format!("snd-{i}");
        let mut tx = pool.begin().await.unwrap();
        let started = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &send_email,
                        language: None,
                        client_ip: "198.51.100.82",
                        idempotency_key: Some(&key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(
            started
                .send_mail(&send_mailer, &store, &store)
                .await
                .unwrap()
        );
    }
    assert_eq!(send_mailer.sent().len(), 3);
    let mut tx = pool.begin().await.unwrap();
    let fourth_send = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &send_email,
                    language: None,
                    client_ip: "198.51.100.82",
                    idempotency_key: Some("snd-3"),
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(fourth_send, Err(AuthError::RateLimited { .. })));

    // 4. Rollback + send fails closed without inserting a row or burning rate limits.
    let rb_email = Email::parse("oob-rb@northwind.example").unwrap();
    let mut tx = pool.begin().await.unwrap();
    let rolled = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &rb_email,
                    language: None,
                    client_ip: "198.51.100.83",
                    idempotency_key: Some("oob-rb-key"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let rb_mark = rolled
        .pending_mail()
        .unwrap()
        .send(&worker, &store, &store)
        .await;
    assert!(
        matches!(rb_mark, Err(AuthError::Conflict(_))),
        "send after rollback must fail closed: {rb_mark:?}"
    );

    // 5. Stale `send()` from an earlier attempt must never overwrite a newer challenge_id.
    let race_email = Email::parse("cas-stale@northwind.example").unwrap();
    let mut tx = pool.begin().await.unwrap();
    let first = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race_email,
                    language: None,
                    client_ip: "198.51.100.84",
                    idempotency_key: Some("cas-key"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let second = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race_email,
                    language: None,
                    client_ip: "198.51.100.84",
                    idempotency_key: Some("cas-key"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_ne!(first.challenge_id, second.challenge_id);

    // Late delivery for `first` must return Ok(false) and leave `second` undelivered.
    assert!(
        !first
            .pending_mail()
            .unwrap()
            .send(&worker, &store, &store)
            .await
            .unwrap()
    );
    // `second` still marks delivered cleanly, and `first` still cannot overwrite it afterwards.
    assert!(
        second
            .pending_mail()
            .unwrap()
            .send(&worker, &store, &store)
            .await
            .unwrap()
    );
    assert!(
        !first
            .pending_mail()
            .unwrap()
            .send(&worker, &store, &store)
            .await
            .unwrap()
    );
    let mut tx = pool.begin().await.unwrap();
    let replay_second = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race_email,
                    language: None,
                    client_ip: "198.51.100.84",
                    idempotency_key: Some("cas-key"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replay_second.is_replay());
    assert_eq!(replay_second.challenge_id, second.challenge_id);

    // 6. Slow `send()` in flight while a retry overwrites `challenge_id` (both when newer is still
    //    undelivered AND when newer is already delivered) must never overwrite the newer record.
    for (sub_idx, deliver_newer_first) in [false, true].into_iter().enumerate() {
        let slow_email = Email::parse(&format!("cas-slow-{sub_idx}@northwind.example")).unwrap();
        let slow_key = format!("cas-slow-key-{sub_idx}");
        let slow_ip = format!("198.51.100.{}", 85 + sub_idx);

        let mut tx = pool.begin().await.unwrap();
        let slow_first = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &slow_email,
                        language: None,
                        client_ip: &slow_ip,
                        idempotency_key: Some(&slow_key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let barrier_sender = BarrierMailSender {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let store_for_slow = store.clone();
        let slow_task = tokio::spawn(async move {
            slow_first
                .send_mail(&barrier_sender, &store_for_slow, &store_for_slow)
                .await
        });
        entered.notified().await;

        let mut tx = pool.begin().await.unwrap();
        let slow_second = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &slow_email,
                        language: None,
                        client_ip: &slow_ip,
                        idempotency_key: Some(&slow_key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(!slow_second.is_replay());

        if deliver_newer_first {
            assert!(
                slow_second
                    .pending_mail()
                    .unwrap()
                    .send(&worker, &store, &store)
                    .await
                    .unwrap()
            );
        }

        release.notify_one();
        assert!(slow_task.await.unwrap().unwrap());
        // Losing the final CAS cannot refund a letter that already left the worker.
        assert_send_counts(
            &store,
            &slow_email,
            &slow_ip,
            1 + u32::from(deliver_newer_first),
        )
        .await;

        if !deliver_newer_first {
            // `slow_first`'s CAS must have left `slow_second` undelivered and intact.
            assert!(
                slow_second
                    .pending_mail()
                    .unwrap()
                    .send(&worker, &store, &store)
                    .await
                    .unwrap()
            );
        }

        let mut tx = pool.begin().await.unwrap();
        let check_replay = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &slow_email,
                        language: None,
                        client_ip: &slow_ip,
                        idempotency_key: Some(&slow_key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(check_replay.is_replay());
        assert_eq!(check_replay.challenge_id, slow_second.challenge_id);
    }

    // 7. Concurrent retry race on one idempotency key:
    //    (a) 3 concurrent tasks: strictly 1 wins CAS, losers give back rate-limit slots so 2 more
    //        fresh starts on the same email+IP still succeed before the 3/15m cap.
    let race3_email = Email::parse("race3@northwind.example").unwrap();
    let race3_ip = "198.51.100.88";
    let barrier3 = Arc::new(tokio::sync::Barrier::new(3));
    let tasks3: Vec<_> = (0..3)
        .map(|_| {
            let worker = worker.clone();
            let (pool, store, policy, email, barrier) = (
                pool.clone(),
                store.clone(),
                policy.clone(),
                race3_email.clone(),
                Arc::clone(&barrier3),
            );
            tokio::spawn(async move {
                barrier.wait().await;
                let mut tx = pool.begin().await.unwrap();
                let started = store
                    .db()
                    .in_identity(&mut tx, async |module| {
                        start_address_validation(
                            module,
                            &store,
                            &policy,
                            &StartAddressCodeRequest {
                                tenant_id: org,
                                place_id: None,
                                email: &email,
                                language: None,
                                client_ip: race3_ip,
                                idempotency_key: Some("concurrent-race-3"),
                                now,
                            },
                        )
                        .await
                    })
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                // Race delivery after all competing starts have committed.
                barrier.wait().await;
                match started.pending_mail() {
                    Some(pending) => {
                        let won = pending.send(&worker, &store, &store).await.unwrap();
                        if won {
                            Some(started.challenge_id)
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })
        })
        .collect();
    let mut winners3 = Vec::new();
    for task in tasks3 {
        if let Some(cid) = task.await.unwrap() {
            winners3.push(cid);
        }
    }
    assert_eq!(
        winners3.len(),
        1,
        "strictly one concurrent retry may transition delivered=false->true: {winners3:?}"
    );
    let mut tx = pool.begin().await.unwrap();
    let replay_r3 = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race3_email,
                    language: None,
                    client_ip: race3_ip,
                    idempotency_key: Some("concurrent-race-3"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replay_r3.is_replay());
    assert_eq!(replay_r3.challenge_id, winners3[0]);

    // Only the current challenge took a slot, so 2 more fresh starts succeed before cap of 3.
    for extra in 0..2 {
        let key = format!("concurrent-race-3-extra-{extra}");
        let mut tx = pool.begin().await.unwrap();
        let started = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &race3_email,
                        language: None,
                        client_ip: race3_ip,
                        idempotency_key: Some(&key),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(
            started
                .pending_mail()
                .unwrap()
                .send(&worker, &store, &store)
                .await
                .unwrap()
        );
    }
    let mut tx = pool.begin().await.unwrap();
    let fourth_r3 = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race3_email,
                    language: None,
                    client_ip: race3_ip,
                    idempotency_key: Some("concurrent-race-3-extra-2"),
                    now,
                },
            )
            .await
        })
        .await;
    tx.rollback().await.unwrap();
    assert!(matches!(fourth_r3, Err(AuthError::RateLimited { .. })));

    //    (b) 8 concurrent tasks on one idempotency key: strictly 1 wins CAS and final record stays
    //        pinned to that winning challenge_id.
    let race8_email = Email::parse("race8@northwind.example").unwrap();
    let race8_ip = "198.51.100.89";
    let barrier8 = Arc::new(tokio::sync::Barrier::new(8));
    let tasks8: Vec<_> = (0..8)
        .map(|_| {
            let worker = worker.clone();
            let (pool, store, policy, email, barrier) = (
                pool.clone(),
                store.clone(),
                policy.clone(),
                race8_email.clone(),
                Arc::clone(&barrier8),
            );
            tokio::spawn(async move {
                barrier.wait().await;
                let mut tx = pool.begin().await.unwrap();
                let started = match store
                    .db()
                    .in_identity(&mut tx, async |module| {
                        start_address_validation(
                            module,
                            &store,
                            &policy,
                            &StartAddressCodeRequest {
                                tenant_id: org,
                                place_id: None,
                                email: &email,
                                language: None,
                                client_ip: race8_ip,
                                idempotency_key: Some("concurrent-race-8"),
                                now,
                            },
                        )
                        .await
                    })
                    .await
                {
                    Ok(started) => {
                        tx.commit().await.unwrap();
                        started
                    }
                    Err(AuthError::RateLimited { .. }) => {
                        tx.rollback().await.unwrap();
                        barrier.wait().await;
                        return None;
                    }
                    Err(err) => panic!("unexpected concurrent start error: {err:?}"),
                };
                barrier.wait().await;
                match started.pending_mail() {
                    Some(pending) => match pending.send(&worker, &store, &store).await {
                        Ok(true) => Some(started.challenge_id),
                        Ok(false) | Err(AuthError::RateLimited { .. }) => None,
                        Err(err) => panic!("unexpected concurrent send error: {err:?}"),
                    },
                    None => None,
                }
            })
        })
        .collect();
    let mut winners8 = Vec::new();
    for task in tasks8 {
        if let Some(cid) = task.await.unwrap() {
            winners8.push(cid);
        }
    }
    assert!(
        winners8.len() <= 1,
        "at most one of 8 concurrent retries may win delivery CAS: {winners8:?}"
    );
    let expected_winner8 = if let Some(winner) = winners8.into_iter().next() {
        winner
    } else {
        // No mail left the worker, so a follow-up retry succeeds cleanly.
        let mut tx = pool.begin().await.unwrap();
        let retry = store
            .db()
            .in_identity(&mut tx, async |module| {
                start_address_validation(
                    module,
                    &store,
                    &policy,
                    &StartAddressCodeRequest {
                        tenant_id: org,
                        place_id: None,
                        email: &race8_email,
                        language: None,
                        client_ip: race8_ip,
                        idempotency_key: Some("concurrent-race-8"),
                        now,
                    },
                )
                .await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(
            retry
                .pending_mail()
                .unwrap()
                .send(&worker, &store, &store)
                .await
                .unwrap()
        );
        retry.challenge_id
    };
    let mut tx = pool.begin().await.unwrap();
    let replay_r8 = store
        .db()
        .in_identity(&mut tx, async |module| {
            start_address_validation(
                module,
                &store,
                &policy,
                &StartAddressCodeRequest {
                    tenant_id: org,
                    place_id: None,
                    email: &race8_email,
                    language: None,
                    client_ip: race8_ip,
                    idempotency_key: Some("concurrent-race-8"),
                    now,
                },
            )
            .await
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(replay_r8.is_replay());
    assert_eq!(replay_r8.challenge_id, expected_winner8);

    store.close().await;
}

/// What one-time state costs. Not a check: run it by name with `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a measurement"]
async fn measure_one_time_state() {
    const CONNECTIONS: usize = 32;
    let database = Database::with(&Target::reader()).await;
    let store = server(&database, u32::try_from(CONNECTIONS).unwrap()).await;
    let tenant_id = tenant(&store).await;
    let person_id = store
        .create_person(person("reader"), Utc::now())
        .await
        .unwrap()
        .id;
    let limit = Limit {
        max: 10,
        window_secs: Some(900),
    };
    for what in [
        "an empty transaction, for comparison",
        "count one attempt",
        "store and take a step",
        "whole password sign-in",
    ] {
        let start = Instant::now();
        let workers: Vec<_> = (0..CONNECTIONS)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move {
                    let mut times = Vec::new();
                    while start.elapsed() < Duration::from_secs(5) {
                        let name = Uuid::now_v7().to_string();
                        let begin = Instant::now();
                        match what {
                            "an empty transaction, for comparison" => {
                                let tx = store.db().identity_write().await.unwrap();
                                tx.commit().await.unwrap();
                            }
                            "count one attempt" => {
                                store.take(CountKey::recent(&name), limit).await.unwrap();
                            }
                            "store and take a step" => {
                                let record = challenge(tenant_id, person_id, &name);
                                one_time::put(&store, record, Utc::now()).await.unwrap();
                                one_time::take::<_, MfaChallengeRecord>(&store, &name, Utc::now())
                                    .await
                                    .unwrap();
                            }
                            _ => {
                                // The calls of `guessing::begin` and `succeeded` for a new device.
                                let (recent, row) =
                                    (CountKey::recent(&name), CountKey::lasting(&name));
                                store
                                    .peek(CountKey::recent("network"), limit)
                                    .await
                                    .unwrap();
                                store.take(recent, limit).await.unwrap();
                                store.take(row, limit).await.unwrap();
                                store.give_back(recent).await.unwrap();
                                store.clear(row).await.unwrap();
                            }
                        }
                        times.push(begin.elapsed());
                    }
                    times
                })
            })
            .collect();
        let mut times = Vec::new();
        for worker in workers {
            times.extend(worker.await.unwrap());
        }
        times.sort_unstable();
        println!(
            "{what}: {:.0} per second, median {:?}, p99 {:?}",
            times.len() as f64 / start.elapsed().as_secs_f64(),
            times[times.len() / 2],
            times[times.len() * 99 / 100]
        );
    }
}
