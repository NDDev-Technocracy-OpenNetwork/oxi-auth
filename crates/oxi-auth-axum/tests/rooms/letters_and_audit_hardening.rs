//! Hardening tests for `LetterCourier` / `security_letter` and the audit log / streaming
//! NDJSON export room.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::{DateTime, Duration, SecondsFormat, TimeDelta, Utc};
use oxi_auth_axum::{Site, start_replacement};
use oxi_auth_core::audit::{ActionCode, AuditActor, AuditEntry, AuditResult, AuditSubject};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::dto::{AuditEntryView, AuditPageResponse};
use oxi_auth_core::letters::{
    LETTER_LEASE, LETTER_LIFETIME, Occasion, SecurityEvent, SecurityLetter,
};
use oxi_auth_core::mail::{
    Mail, MailData, MailDelay, MailError, MailKind, MailPlace, MailRecipient, MailRefusal,
    MailSender,
};
use oxi_auth_core::people::{Member, StartingRole};
use oxi_auth_core::ports::{
    AttemptStore, AuditStore, ContactStore, DynLetterStore, DynMailSender, LetterStore,
};
use oxi_auth_core::rate_limit::CountKey;
use oxi_auth_core::recovery::{ContactReplacement, Helper};
use oxi_auth_providers::mail::LetterCourier;
use serde_json::{Value, json};
use tokio::sync::{Barrier, watch};
use tokio::task::JoinSet;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::path;
use wiremock::{Mock, ResponseTemplate};

use crate::support::{ALICE, EnvOptions, LogCapture, PASSWORD, TestEnv, listen, send_get, sign_in};

const BOB: &str = "bob@example.test";
const EVE: &str = "eve@example.test";

/// Harness with `env` placed last so pools close cleanly before the temporary database drops.
struct AuditHarness {
    tenant_a: Uuid,
    branch_a1: Uuid,
    branch_a2: Uuid,
    alice: Member,
    bob: Member,
    alice_bearer: String,
    bob_bearer: String,
    tenant_b: Uuid,
    eve: Member,
    eve_bearer: String,
    env: TestEnv,
}

impl AuditHarness {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let tenant_a = env.tenant("audit-hardening-a").await;
        let branch_a1 = env.place(tenant_a, tenant_a, "branch").await;
        let branch_a2 = env.place(tenant_a, tenant_a, "branch").await;
        let alice = env.alice(tenant_a).await;
        let bob = env.member(tenant_a, BOB, Some(PASSWORD), None, false).await;
        env.give(&bob, &["auth.journal.view"], branch_a1).await;
        let alice_bearer = sign_in(&env.app, tenant_a, ALICE, PASSWORD).await.bearer;
        let bob_bearer = sign_in(&env.app, tenant_a, BOB, PASSWORD).await.bearer;

        let tenant_b = env.tenant("audit-hardening-b").await;
        let eve = env
            .member(
                tenant_b,
                EVE,
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;
        let eve_bearer = sign_in(&env.app, tenant_b, EVE, PASSWORD).await.bearer;

        Self {
            tenant_a,
            branch_a1,
            branch_a2,
            alice,
            bob,
            alice_bearer,
            bob_bearer,
            tenant_b,
            eve,
            eve_bearer,
            env,
        }
    }

    async fn get_json(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let (st, _, body) =
            send_get(&self.env.app, path, &[(AUTHORIZATION.as_str(), bearer)]).await;
        (st, body)
    }

    async fn get_raw(&self, bearer: &str, path: &str) -> (StatusCode, HeaderMap, String) {
        let req = Request::get(path)
            .header(AUTHORIZATION, bearer)
            .body(Body::empty())
            .unwrap();
        let resp = self.env.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }
}

fn rfc3339(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Scripted in-process mail sender for deterministic concurrency, backoff, and poison-pill tests.
#[derive(Clone)]
struct ScriptedMailSender {
    state: Arc<Mutex<ScriptedState>>,
    delay: StdDuration,
}

#[derive(Default)]
struct ScriptedState {
    /// Delivered letter IDs in arrival order (duplicates are preserved so assertions catch them).
    delivered: Vec<Uuid>,
    /// Optional one-shot outcome applied to the first letter seen (recording its ID in `failed_first_id`).
    fail_first: Option<MailError>,
    failed_first_id: Option<Uuid>,
    /// Default outcome for all other letters.
    default_outcome: Option<Result<(), MailError>>,
}

impl ScriptedMailSender {
    fn ok_with_delay(delay: StdDuration) -> Self {
        Self {
            state: Arc::new(Mutex::new(ScriptedState::default())),
            delay,
        }
    }

    fn set_default(&self, outcome: Result<(), MailError>) {
        self.state.lock().unwrap().default_outcome = Some(outcome);
    }

    fn fail_first_with(&self, err: MailError) {
        self.state.lock().unwrap().fail_first = Some(err);
    }

    fn failed_first_id(&self) -> Option<Uuid> {
        self.state.lock().unwrap().failed_first_id
    }

    fn delivered(&self) -> Vec<Uuid> {
        self.state.lock().unwrap().delivered.clone()
    }
}

impl MailSender for ScriptedMailSender {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let mut guard = self.state.lock().unwrap();
        let outcome = if let Some(err) = guard.fail_first.take() {
            guard.failed_first_id = Some(mail.id);
            Err(err)
        } else {
            guard.default_outcome.unwrap_or(Ok(()))
        };
        if outcome.is_ok() {
            guard.delivered.push(mail.id);
        }
        outcome
    }
}

fn courier_with_store(
    letters: Arc<DynLetterStore<'static>>,
    clock: Arc<dyn Clock>,
    sender: ScriptedMailSender,
) -> LetterCourier {
    let sender: Arc<DynMailSender<'static>> = Arc::from(DynMailSender::new_box(sender));
    LetterCourier::new(letters, Some(sender), clock)
}

fn courier_with(env: &TestEnv, sender: ScriptedMailSender) -> LetterCourier {
    let delivery = env.state.letter_delivery();
    courier_with_store(delivery.store, delivery.clock, sender)
}

async fn pending_letter_count(env: &TestEnv) -> u64 {
    env.execute_as_identity(sqlx::query("SELECT id FROM security_letter"))
        .await
        .unwrap()
        .rows_affected()
}

/// 16 parallel `LetterCourier` tasks across 2 distinct server replicas racing on `TAKE_LETTERS`
/// deliver all 64 letters with strictly zero double-sends and zero lost rows.
#[tokio::test]
async fn letter_courier_16_parallel_tasks_deliver_every_letter_exactly_once() {
    let env = TestEnv::start_with(EnvOptions {
        tenant_connections: 4,
        identity_connections: 8,
        ..EnvOptions::default()
    })
    .await;
    let replica2 = env.second_replica().await;
    let tenant = env.tenant("parallel-letters").await;
    let alice = env.alice(tenant).await;
    let total = 64usize;
    let occasion = Occasion::at(env.clock.now());
    for _ in 0..total {
        env.pg
            .warn_person(alice.person_id, SecurityEvent::PasswordChanged, &occasion)
            .await
            .unwrap();
    }
    assert_eq!(
        pending_letter_count(&env).await,
        u64::try_from(total).unwrap()
    );

    let sender = ScriptedMailSender::ok_with_delay(StdDuration::from_millis(3));
    let barrier = Arc::new(Barrier::new(16));
    let (_tx, stop) = watch::channel(false);
    let replica2_letters: Arc<DynLetterStore<'static>> =
        Arc::from(DynLetterStore::new_box(replica2.pg.clone()));

    let replica1_letters = env.state.letter_delivery().store;
    let mut tasks = JoinSet::new();
    for idx in 0..16 {
        let letters = if idx % 2 == 0 {
            Arc::clone(&replica1_letters)
        } else {
            Arc::clone(&replica2_letters)
        };
        let courier = courier_with_store(letters, Arc::clone(env.state.clock()), sender.clone());
        let barrier = Arc::clone(&barrier);
        let stop = stop.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            let mut taken_total = 0usize;
            loop {
                let taken = courier.deliver_due(&stop).await.unwrap();
                taken_total += taken;
                if taken == 0 {
                    break;
                }
            }
            taken_total
        });
    }

    let mut claimed = 0usize;
    while let Some(res) = tasks.join_next().await {
        claimed += res.unwrap();
    }

    let delivered = sender.delivered();
    let unique: BTreeSet<Uuid> = delivered.iter().copied().collect();
    assert_eq!(
        claimed, total,
        "16 parallel couriers across 2 replicas must claim every queued letter once"
    );
    assert_eq!(
        delivered.len(),
        total,
        "strictly zero double-sends across 16 parallel couriers"
    );
    assert_eq!(
        unique.len(),
        total,
        "every distinct letter ID must be delivered exactly once"
    );
    assert_eq!(pending_letter_count(&env).await, 0);

    // Advancing past the lease proves no un-finished row reappears.
    env.clock.advance(LETTER_LEASE * 2);
    let after_lease = courier_with(&env, sender.clone())
        .deliver_due(&stop)
        .await
        .unwrap();
    assert_eq!(after_lease, 0);
    drop(replica2);
}

/// Transient errors trigger exponential backoff; permanent refusals and corrupt DB poison pills
/// are removed without blocking or delaying healthy letters in the same queue.
#[tokio::test]
async fn letter_courier_backoff_permanent_refusal_and_poison_pill_do_not_block_queue() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("poison-letters").await;
    let alice = env.alice(tenant).await;
    let (_tx, stop) = watch::channel(false);

    // A) Transient failure backoff: 1 min -> 2 min -> success.
    env.pg
        .warn_person(
            alice.person_id,
            SecurityEvent::NewDevice,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    let sender = ScriptedMailSender::ok_with_delay(StdDuration::ZERO);
    sender.set_default(Err(MailError::later(MailDelay::Deferred)));
    let courier = courier_with(&env, sender.clone());

    assert_eq!(courier.deliver_due(&stop).await.unwrap(), 1);
    assert!(sender.delivered().is_empty());
    env.clock.advance(TimeDelta::seconds(59));
    assert_eq!(courier.deliver_due(&stop).await.unwrap(), 0);
    env.clock.advance(TimeDelta::seconds(1));
    assert_eq!(courier.deliver_due(&stop).await.unwrap(), 1);

    // Second failure pushes next try to +2 minutes.
    env.clock.advance(TimeDelta::seconds(119));
    assert_eq!(courier.deliver_due(&stop).await.unwrap(), 0);
    env.clock.advance(TimeDelta::seconds(1));
    sender.set_default(Ok(()));
    assert_eq!(courier.deliver_due(&stop).await.unwrap(), 1);
    assert_eq!(sender.delivered().len(), 1);
    assert_eq!(pending_letter_count(&env).await, 0);

    // B) Permanent refusal (`MailError::Never`) on one letter must drop that poison letter while
    // every healthy sibling in the same batch delivers immediately.
    let sender_perm = ScriptedMailSender::ok_with_delay(StdDuration::ZERO);
    sender_perm.fail_first_with(MailError::never(MailRefusal::Recipient));
    for _ in 0..9 {
        env.pg
            .warn_person(
                alice.person_id,
                SecurityEvent::AddressAdded,
                &Occasion::at(env.clock.now()),
            )
            .await
            .unwrap();
    }
    assert_eq!(pending_letter_count(&env).await, 9);
    let courier_perm = courier_with(&env, sender_perm.clone());
    assert_eq!(courier_perm.deliver_due(&stop).await.unwrap(), 9);
    let poison_id = sender_perm
        .failed_first_id()
        .expect("first letter must have received permanent refusal");
    let delivered_perm: BTreeSet<Uuid> = sender_perm.delivered().into_iter().collect();
    assert_eq!(delivered_perm.len(), 8);
    assert!(!delivered_perm.contains(&poison_id));
    assert_eq!(
        pending_letter_count(&env).await,
        0,
        "permanently refused poison letter must be removed from queue"
    );

    // C) Corrupt DB row (`security_letter.address` malformed without `@`) sitting at the head of
    // the queue (earliest `next_try_at`) must NOT abort or delay healthy letters in the same batch.
    let corrupt_id = Uuid::now_v7();
    let earlier = env.clock.now() - TimeDelta::minutes(10);
    env.execute_as_identity(
        sqlx::query(
            "INSERT INTO security_letter (id, person_id, address, event, at, next_try_at)
             VALUES ($1, $2, 'corrupt-poison-no-at-sign', 'password_changed', $3, $3)",
        )
        .bind(corrupt_id)
        .bind(alice.person_id)
        .bind(earlier),
    )
    .await
    .unwrap();
    for _ in 0..8 {
        env.pg
            .warn_person(
                alice.person_id,
                SecurityEvent::SecondFactorAdded,
                &Occasion::at(env.clock.now()),
            )
            .await
            .unwrap();
    }

    let sender_db = ScriptedMailSender::ok_with_delay(StdDuration::ZERO);
    let courier_db = courier_with(&env, sender_db.clone());
    let taken = courier_db
        .deliver_due(&stop)
        .await
        .expect("corrupt DB poison row must not fail healthy batch");
    assert_eq!(
        taken, 8,
        "all 8 healthy letters must be taken and delivered"
    );
    assert_eq!(sender_db.delivered().len(), 8);
    assert_eq!(
        pending_letter_count(&env).await,
        0,
        "corrupt DB poison row must be purged so it never poisons subsequent batches"
    );
}

/// Structured logs and error messages from `LetterCourier`, `MailSender`, `security_letter`
/// decoding, and `rooms::recovery::start_replacement` never leak email addresses, codes, or
/// rendered letter subjects.
#[tokio::test]
async fn letter_courier_and_recovery_never_leak_emails_codes_or_subjects_in_logs_or_errors() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("pii-mail-audit").await;
    let canary_email = "canary-secret-alice-9911@example.org";
    let corrupt_canary = "corrupt-canary-addr-7722";
    let canary_code = "98765432";
    let canary_subject = "CANARY-SUBJECT-8833";
    let user = env
        .member(tenant, canary_email, Some(PASSWORD), None, false)
        .await;

    // Verify Debug/Display surfaces directly.
    let mail = Mail {
        id: Uuid::now_v7(),
        place: MailPlace::root(tenant),
        language: None,
        kind: MailKind::PASSWORD_RESET,
        recipient: MailRecipient::from_verified(canary_email),
        data: MailData::new()
            .text("code", canary_code)
            .text("subject_hint", canary_subject)
            .number("minutes", 10),
    };
    let mail_dbg = format!("{mail:?}");
    let letter_dbg = format!(
        "{:?}",
        SecurityLetter {
            id: Uuid::now_v7(),
            person_id: user.person_id,
            recipient: Email::parse(canary_email).unwrap(),
            locale: Some("en".to_owned()),
            event: SecurityEvent::PasswordChanged,
            detail: Some(canary_subject.to_owned()),
            at: env.clock.now(),
            until: None,
            site: Some("https://auth.example.test".to_owned()),
            device: None,
            place: vec![tenant],
            failures: 1,
        }
    );
    let err_texts = [
        mail_dbg,
        letter_dbg,
        MailError::later(MailDelay::Unreachable).to_string(),
        MailError::never(MailRefusal::Subject).to_string(),
        MailError::never(MailRefusal::Recipient).to_string(),
    ];

    let log = LogCapture::default();
    let _listening = listen(&log);
    let (_tx, stop) = watch::channel(false);

    // 1) Transient 503 and permanent 422 via real `ProjectMailSender` + `LetterCourier`.
    env.ext_server.reset().await;
    Mock::given(path("/emails"))
        .respond_with(ResponseTemplate::new(422).set_body_string(format!(
            "recipient {canary_email} rejected for subject {canary_subject}"
        )))
        .mount(&env.ext_server)
        .await;
    env.pg
        .warn_person(
            user.person_id,
            SecurityEvent::PasswordChanged,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    let real_courier = LetterCourier::from_delivery(env.state.letter_delivery());
    let _ = real_courier.deliver_due(&stop).await;

    // 2) Expired letter warning (`security_letter_expired`).
    env.pg
        .warn_person(
            user.person_id,
            SecurityEvent::NewDevice,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    env.clock.advance(LETTER_LIFETIME + TimeDelta::minutes(1));
    let _ = real_courier.deliver_due(&stop).await;

    // 3) Corrupt DB row poison pill with a canary address.
    env.execute_as_identity(
        sqlx::query(
            "INSERT INTO security_letter (id, person_id, address, event, at, next_try_at)
             VALUES ($1, $2, $3, 'password_changed', $4, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(user.person_id)
        .bind(corrupt_canary)
        .bind(env.clock.now()),
    )
    .await
    .unwrap();
    let _ = real_courier.deliver_due(&stop).await;

    // 4) `rooms::recovery::start_replacement` when mail server fails with 503.
    env.ext_server.reset().await;
    Mock::given(path("/emails"))
        .respond_with(ResponseTemplate::new(503).set_body_string(format!(
            "upstream unavailable for {canary_email} code {canary_code}"
        )))
        .mount(&env.ext_server)
        .await;
    let contacts = env.pg.contacts_of(user.person_id).await.unwrap();
    let old_contact_id = contacts[0].id;
    let new_canary_email = "replacement-canary-6644@example.org";
    let replacement = ContactReplacement::new(
        user.person_id,
        old_contact_id,
        &Contact::Email(Email::parse(new_canary_email).unwrap()),
        Helper::Above(AuditActor::System),
    );
    let site = Site::new("https://auth.example.test").unwrap();
    let repl_err = start_replacement(&env.state, tenant, &site, replacement)
        .await
        .expect_err("unreachable mail server must return error");
    let repl_err_str = format!("{repl_err:?}");

    let all_surfaces: Vec<String> = log
        .lines()
        .into_iter()
        .chain(err_texts)
        .chain([repl_err_str])
        .collect();
    assert!(
        !log.lines().is_empty(),
        "expected structured warning/error log events to be captured"
    );

    for surface in &all_surfaces {
        for forbidden in [
            canary_email,
            "canary-secret-alice",
            corrupt_canary,
            new_canary_email,
            "replacement-canary-6644",
            canary_code,
            canary_subject,
        ] {
            assert!(
                !surface.contains(forbidden),
                "sensitive mail data '{forbidden}' leaked into log/error surface: {surface}"
            );
        }
    }
}

/// Cross-tenant and cross-place cursor replay never leak foreign rows or act as an existence
/// oracle; malformed, truncated, non-canonical, oversized, and out-of-range cursors/timestamps
/// always return `400 Bad Request` without panics or `500` errors.
#[tokio::test]
async fn audit_cursor_cross_tenant_replay_and_malformed_cursors_are_safe() {
    let h = AuditHarness::start().await;
    let now = h.env.clock.now();

    let a_branch1 = AuditEntry::new(
        h.tenant_a,
        ActionCode::of_project("cases.tenant_a_b1").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: h.alice.person_id,
        },
        now - Duration::minutes(10),
    )
    .at_place(h.branch_a1);
    let a_branch2 = AuditEntry::new(
        h.tenant_a,
        ActionCode::of_project("cases.tenant_a_b2").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: h.alice.person_id,
        },
        now - Duration::minutes(5),
    )
    .at_place(h.branch_a2);
    let b_entry = AuditEntry::new(
        h.tenant_b,
        ActionCode::of_project("cases.tenant_b_own").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: h.eve.person_id,
        },
        now - Duration::minutes(15),
    )
    .at_place(h.tenant_b);

    for entry in [&a_branch1, &a_branch2, &b_entry] {
        h.env.pg.record(entry.clone()).await.unwrap();
    }

    // Grab real cursor from Tenant A (`a_branch2`).
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            "/v1/auth/audit?action=cases.tenant_a_b2&limit=10",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let a_page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(a_page.entries.len(), 1);
    let tenant_a_cursor = a_page.entries[0].cursor.clone();
    let forged_same_ts_cursor = format!(
        "{}.{}",
        a_page.entries[0].at.timestamp_micros(),
        Uuid::now_v7()
    );

    // 1) Cross-tenant cursor replay on BOTH list and export: Tenant B (Eve) sees ONLY Tenant B's
    // own rows and ZERO rows of Tenant A; response is indistinguishable from a forged random UUID
    // cursor at the same timestamp (no cross-tenant existence oracle).
    let (st_real, raw_real) = h
        .get_json(
            &h.eve_bearer,
            &format!("/v1/auth/audit?cursor={tenant_a_cursor}"),
        )
        .await;
    let (st_forged, raw_forged) = h
        .get_json(
            &h.eve_bearer,
            &format!("/v1/auth/audit?cursor={forged_same_ts_cursor}"),
        )
        .await;
    assert_eq!(st_real, StatusCode::OK, "{raw_real}");
    assert_eq!(st_forged, StatusCode::OK, "{raw_forged}");
    assert_eq!(
        raw_real, raw_forged,
        "replaying a foreign tenant cursor must not leak existence"
    );
    let eve_page: AuditPageResponse = serde_json::from_value(raw_real).unwrap();
    assert!(
        eve_page
            .entries
            .iter()
            .all(|e| e.id != a_branch1.id && e.id != a_branch2.id)
    );
    assert!(eve_page.entries.iter().any(|e| e.id == b_entry.id));

    let (st_exp, _, exp_body) = h
        .get_raw(
            &h.eve_bearer,
            &format!("/v1/auth/audit/export?cursor={tenant_a_cursor}"),
        )
        .await;
    assert_eq!(st_exp, StatusCode::OK, "{exp_body}");
    assert!(!exp_body.contains("tenant_a_b1") && !exp_body.contains("tenant_a_b2"));

    // 2) Cross-place cursor replay: Branch A1 auditor Bob replays Branch A2's cursor and sees ONLY
    // Branch A1 entries.
    let (st_bob, raw_bob) = h
        .get_json(
            &h.bob_bearer,
            &format!("/v1/auth/audit?cursor={tenant_a_cursor}"),
        )
        .await;
    assert_eq!(st_bob, StatusCode::OK, "{raw_bob}");
    let bob_page: AuditPageResponse = serde_json::from_value(raw_bob).unwrap();
    assert_eq!(
        bob_page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![a_branch1.id]
    );

    // 3) Malformed, truncated, overflowed, non-canonical, oversized, and PG-out-of-range cursors
    // must ALL return 400 Bad Request on both `/v1/auth/audit` and `/v1/auth/audit/export`.
    let huge_cursor = format!("1766400000000000.{}", "a".repeat(2048));
    let bad_cursors = [
        "".to_owned(),
        ".".to_owned(),
        "12345".to_owned(),
        "1766400000000000.".to_owned(),
        ".019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        "1766400000000000.019b4c1e-7a55".to_owned(),
        "99999999999999999999999.019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        "-99999999999999999999999.019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        // Extreme chrono-valid timestamps outside PostgreSQL TIMESTAMPTZ / RFC 3339 4-digit years:
        "-8000000000000000000.019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        "8210298412799999999.019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        // Leading '+' and non-canonical UUID forms:
        "%2B1766400000000000.019b4c1e-7a55-7c3f-8a01-000000000000".to_owned(),
        "1766400000000000.%7B019b4c1e-7a55-7c3f-8a01-000000000000%7D".to_owned(),
        "1766400000000000.019b4c1e7a557c3f8a01000000000000".to_owned(),
        "1766400000000000.019B4C1E-7A55-7C3F-8A01-000000000000".to_owned(),
        huge_cursor,
    ];
    let export_rl_key = format!("audit_export:{}:{}", h.tenant_a, h.alice.person_id);
    for bad in &bad_cursors {
        for base in ["/v1/auth/audit", "/v1/auth/audit/export"] {
            h.env
                .state
                .attempts()
                .clear(CountKey::recent(&export_rl_key))
                .await
                .unwrap();
            let path = format!("{base}?cursor={bad}");
            let (st, body) = h.get_json(&h.alice_bearer, &path).await;
            assert_eq!(
                (st, &body["error"]),
                (StatusCode::BAD_REQUEST, &json!("invalid_request")),
                "cursor test failed for {path}: {body}"
            );
        }
    }

    // Extreme `since` / `until` outside PostgreSQL safe 4-digit UTC years must also return 400.
    for query in [
        "since=-9999-01-01T00:00:00Z",
        "until=-9999-01-01T00:00:00Z",
        "since=%2B10000-01-01T00:00:00Z",
    ] {
        for base in ["/v1/auth/audit", "/v1/auth/audit/export"] {
            h.env
                .state
                .attempts()
                .clear(CountKey::recent(&export_rl_key))
                .await
                .unwrap();
            let path = format!("{base}?{query}");
            let (st, body) = h.get_json(&h.alice_bearer, &path).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "out-of-range time filter must return 400, not 500, for {path}: {body}"
            );
        }
    }
}

/// NDJSON export strictly escapes `\n`, `\r`, `U+2028`, `U+2029`, and ASCII control characters
/// so every exported audit record occupies strictly one line with zero forged-line injection.
#[tokio::test]
async fn audit_ndjson_export_escapes_newlines_unicode_line_separators_and_control_chars() {
    let h = AuditHarness::start().await;
    let at = h.env.clock.now() - Duration::minutes(1);
    let entry_id = Uuid::now_v7();

    let forged_nl =
        "before\n{\"id\":\"00000000-0000-0000-0000-000000000000\",\"action\":\"auth.forged\"}";
    let forged_crlf = "line1\r\nline2\rline3";
    let forged_nel = "nel\u{0085}{\"action\":\"auth.forged_nel\"}";
    let forged_u2028 = "sep\u{2028}{\"action\":\"auth.forged_2028\"}";
    let forged_u2029 = "para\u{2029}{\"action\":\"auth.forged_2029\"}";
    let controls = "ctrl\x01\x08\x0b\x0c\x1b\x1f\tend";

    let details = json!({
        "nl": forged_nl,
        "crlf": forged_crlf,
        "nel": forged_nel,
        "u2028": forged_u2028,
        "u2029": forged_u2029,
        "ctrl": controls,
    });

    h.env
        .execute_as_tenant(
            h.tenant_a,
            sqlx::query(
                "INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind, actor_id, place_id, details)
                 VALUES ($1, $2, $3, 'cases.ndjson_escape_test', 'done', 'person', $4, $5, $6)",
            )
            .bind(entry_id)
            .bind(h.tenant_a)
            .bind(at)
            .bind(h.alice.person_id)
            .bind(h.branch_a1)
            .bind(&details),
        )
        .await
        .unwrap();

    let (st, headers, body) = h
        .get_raw(
            &h.alice_bearer,
            "/v1/auth/audit/export?action=cases.ndjson_escape_test",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CONTENT_TYPE], "application/x-ndjson; charset=utf-8");
    assert!(body.ends_with('\n'), "NDJSON body must end with LF");

    // Splitting on LF or ANY Unicode line terminator must yield strictly 1 record line.
    let trimmed = body.strip_suffix('\n').unwrap();
    let lines: Vec<&str> = trimmed.split('\n').collect();
    assert_eq!(
        lines.len(),
        1,
        "NDJSON export must contain strictly 1 line for 1 record, got: {lines:?}"
    );
    let line = lines[0];
    assert!(
        !line.contains(['\r', '\n', '\u{0085}', '\u{2028}', '\u{2029}']),
        "NDJSON record line must not contain raw CR, LF, NEL, U+2028, or U+2029: {line:?}"
    );
    assert!(
        !line.bytes().any(|b| b < 0x20),
        "NDJSON record line must not contain raw ASCII control characters: {line:?}"
    );
    assert!(
        line.contains("\\u0085") && line.contains("\\u2028") && line.contains("\\u2029"),
        "NEL, U+2028, and U+2029 must be JSON-escaped in NDJSON output: {line}"
    );

    // Lossless JSON round-trip preserves exact stored details.
    let parsed: AuditEntryView = serde_json::from_str(line).unwrap();
    assert_eq!(parsed.id, entry_id);
    assert_eq!(parsed.details["nl"], forged_nl);
    assert_eq!(parsed.details["crlf"], forged_crlf);
    assert_eq!(parsed.details["nel"], forged_nel);
    assert_eq!(parsed.details["u2028"], forged_u2028);
    assert_eq!(parsed.details["u2029"], forged_u2029);
    assert_eq!(parsed.details["ctrl"], controls);
}

/// Limit/window boundary conditions, empty results, and missing `auth.journal.view` refusal on
/// requested places behave consistently across both list and export endpoints.
#[tokio::test]
async fn audit_bounds_empty_results_and_missing_journal_view_permission() {
    let h = AuditHarness::start().await;
    let base = h.env.clock.now() - Duration::minutes(30);
    let subject = AuditSubject::new("case", "bounds-1").unwrap();

    let e1 = AuditEntry::new(
        h.tenant_a,
        ActionCode::of_project("cases.bounds_check").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: h.alice.person_id,
        },
        base,
    )
    .at_place(h.branch_a1)
    .with_subject(subject.clone());
    let e2 = AuditEntry::new(
        h.tenant_a,
        ActionCode::of_project("cases.bounds_check").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: h.alice.person_id,
        },
        base + Duration::seconds(10),
    )
    .at_place(h.branch_a1)
    .with_subject(subject);
    h.env.pg.record(e1.clone()).await.unwrap();
    h.env.pg.record(e2.clone()).await.unwrap();

    // 1) Empty result on both list and export.
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            "/v1/auth/audit?action=cases.does_not_exist",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let empty_page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert!(empty_page.entries.is_empty());
    assert!(empty_page.next_cursor.is_none());

    let (st, _, empty_ndjson) = h
        .get_raw(
            &h.alice_bearer,
            "/v1/auth/audit/export?action=cases.does_not_exist",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{empty_ndjson}");
    assert!(empty_ndjson.is_empty());

    // 2) Exact inclusive window `since == until == e1.at` returns e1; `since == e2.at + 1us` returns empty.
    let exact_ts = rfc3339(e1.at());
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            &format!("/v1/auth/audit?action=cases.bounds_check&since={exact_ts}&until={exact_ts}"),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let exact_page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        exact_page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e1.id]
    );

    let after_e2 = rfc3339(e2.at() + Duration::microseconds(1));
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            &format!("/v1/auth/audit?action=cases.bounds_check&since={after_e2}"),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let after_page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert!(after_page.entries.is_empty());

    // 3) `limit` bounds on list & export.
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            "/v1/auth/audit?action=cases.bounds_check&limit=1",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let one_page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(one_page.entries.len(), 1);
    assert_eq!(one_page.entries[0].id, e2.id);
    assert!(one_page.next_cursor.is_some());

    // List rejects limit=0 identically to export, clamps limit=9999 -> <=500, and rejects u16 overflow.
    let (st, body) = h
        .get_json(
            &h.alice_bearer,
            "/v1/auth/audit?action=cases.bounds_check&limit=0",
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );

    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            "/v1/auth/audit?action=cases.bounds_check&limit=9999",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let clamped_high: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(clamped_high.entries.len(), 2);

    let (st, _) = h
        .get_json(&h.alice_bearer, "/v1/auth/audit?limit=65536")
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, body) = h
        .get_json(&h.alice_bearer, "/v1/auth/audit/export?limit=0")
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );

    let (st, _, one_ndjson) = h
        .get_raw(
            &h.alice_bearer,
            "/v1/auth/audit/export?action=cases.bounds_check&limit=1",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{one_ndjson}");
    assert_eq!(one_ndjson.lines().count(), 1);

    // 4) Refusal without `auth.journal.view` on requested `place_id` (both list & export) + audited.
    for path in [
        format!("/v1/auth/audit?place_id={}", h.branch_a2),
        format!("/v1/auth/audit/export?place_id={}", h.branch_a2),
    ] {
        let (st, body) = h.get_json(&h.bob_bearer, &path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{path}: {body}"
        );
    }
    h.env.pg.settle_refusals().await;
    let (st, raw) = h
        .get_json(
            &h.alice_bearer,
            &format!(
                "/v1/auth/audit?actor_id={}&action=auth.access_denied",
                h.bob.person_id
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let refusals: AuditPageResponse = serde_json::from_value(raw).unwrap();
    let count_for_a2 = refusals
        .entries
        .iter()
        .filter(|e| {
            e.place_id == Some(h.branch_a2) && e.permission.as_deref() == Some("auth.journal.view")
        })
        .count();
    assert_eq!(
        count_for_a2, 2,
        "both list and export refusals on forbidden place must be audited"
    );
}
