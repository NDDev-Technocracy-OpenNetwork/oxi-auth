//! Regression tests for runtime panic and integer/timestamp overflow boundaries in
//! `oxi-auth-core`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, TimeDelta, Utc};
use oxi_auth_core::access_key::{
    Caller, Door, Holder, HolderKeys, HolderStatus, KeyRow, PresentedKey, ServiceRow, StoredKey,
    check_key,
};
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::consent::{
    Acceptance, Consents, Document, DocumentKey, Language, NewVersion, Pending, PendingSecret,
    Published, Speaker, Statement, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::delegation::{
    AcceptedState, Acting, Actor, RejectionCause, StateKey, SubjectRow,
};
use oxi_auth_core::erasure::{
    Acknowledged, Ask, By, Code, Erasure, ForeignLine, Grace, JournalLine, KnownStep, Receipt,
    RequestRefusal, Stage, StepBook, StepFailure, StepOwner, StepRow, StepState, keep_line,
};
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain, KeyState, SigningStatus};
use oxi_auth_core::letters::{SecurityEvent, SecurityLetter};
use oxi_auth_core::one_time::AddressProof;
use oxi_auth_core::ports::SigningKeyMetadata;
use oxi_auth_core::privacy::ErasureJurisdiction;
use oxi_auth_core::recovery::{RecoveryOrigin, RecoveryPass};
use oxi_auth_core::refresh::{
    RefreshDecision, RefreshLimits, RefreshRefusal, RefreshRow, RefreshToken,
};
use oxi_auth_core::rights::{Access, PersonStatus, PlacePath, Source};
use oxi_auth_core::{SealingKey, SealingKeyRing};
use serde_json::Map;
use uuid::Uuid;

fn sample_time() -> DateTime<Utc> {
    DateTime::from_timestamp(1_797_961_500, 0).unwrap()
}

#[test]
fn catch_up_with_i64_min_applied_returns_chain_differs_without_panicking() {
    let org = Uuid::now_v7();
    let path = PlacePath::of_root(org);
    let subject = SubjectRow::new(path, "trial".to_owned(), "run-1".to_owned()).unwrap();
    let reader = Acting::Service {
        service: Uuid::now_v7(),
        access: Access::Allowed(Source::Owner {
            assignment: Uuid::now_v7(),
        }),
    };
    let applied = Some(AcceptedState {
        number: i64::MIN,
        state: StateKey::from([0x11; 32]),
    });

    let err = subject
        .catch_up(&reader, applied, &[])
        .expect_err("negative applied number must fail cleanly");
    assert_eq!(
        *err.for_journal(),
        RejectionCause::ChainDiffers { last: None }
    );
}

#[test]
fn erasure_request_and_restart_handle_extreme_and_negative_grace_without_panicking() {
    let now = sample_time();
    let base = Ask {
        id: Uuid::now_v7(),
        person: Uuid::now_v7(),
        status: PersonStatus::Active,
        by: By::Themself { fresh: true },
        grace: Grace::Lasts(Duration::MAX),
        due_by: None,
        last_owner_of: Vec::new(),
    };
    assert_eq!(
        Erasure::request(base.clone(), now).expect_err("overflowing grace must be refused"),
        RequestRefusal::GraceBeyondTerm
    );

    for bad_grace in [Duration::seconds(-3600), Duration::zero()] {
        let non_positive = Ask {
            grace: Grace::Lasts(bad_grace),
            ..base.clone()
        };
        assert_eq!(
            Erasure::request(non_positive, now)
                .expect_err("non-positive Grace::Lasts must be refused"),
            RequestRefusal::ReturnBeforeRequest
        );
    }

    let immediate = Ask {
        grace: Grace::None,
        ..base
    };
    let (erasure, _) = Erasure::request(immediate, now).expect("immediate grace starts waiting");
    assert!(matches!(erasure.stage, Stage::Waiting { until, .. } if until == now));

    let mut huge_restart = Erasure {
        grace: Grace::Lasts(Duration::MAX),
        ..erasure
    };
    let _ = huge_restart.restart(Uuid::now_v7(), now);
    assert!(matches!(
        huge_restart.stage,
        Stage::Waiting { until, .. } if until == DateTime::<Utc>::MAX_UTC
    ));
}

#[test]
fn erasure_keep_line_does_not_panic_on_extreme_term_or_timestamps() {
    let now = sample_time();
    let kept = keep_line(Some(now), Some(&[]), Duration::MAX, now);
    assert!(kept.is_some());

    let near_max = DateTime::<Utc>::MAX_UTC;
    let kept_max = keep_line(Some(near_max), Some(&[]), Duration::days(30), now);
    assert!(kept_max.is_some());

    let at_min = DateTime::<Utc>::MIN_UTC;
    let kept_neg = keep_line(Some(at_min), Some(&[]), Duration::seconds(-30), now);
    assert!(kept_neg.is_none());
}

#[test]
fn erasure_step_book_start_and_record_survive_extreme_lease_and_u32_max_counters() {
    let now = sample_time();
    let erasure_id = Uuid::now_v7();
    let person_id = Uuid::now_v7();
    let line = JournalLine::from(ForeignLine {
        erasure: erasure_id,
        people: Code::fixed("users"),
        person: person_id,
        joined: Some(Vec::new()),
        sealed_at: now,
        origin: Code::fixed("project"),
        project: BTreeMap::new(),
        rest: Map::new(),
    });
    let receipt = Receipt {
        erasure: erasure_id,
        line: line.digest().unwrap(),
        stored_at: now,
    };
    let ack = Acknowledged::new(line, receipt).unwrap();
    let step_name = Code::fixed("project_records");
    let known = [KnownStep {
        name: step_name.clone(),
        owner: StepOwner::Project,
        retired: false,
    }];
    let rows = BTreeMap::from([(
        step_name.clone(),
        StepRow {
            state: StepState::Failed {
                retry_at: now - Duration::seconds(1),
                reason: Code::fixed("timeout"),
            },
            attempt: u32::MAX,
            failures: u32::MAX,
            answered: false,
        },
    )]);
    let mut book = StepBook::from_rows(erasure_id, erasure_id, vec![person_id], rows);

    let order = book
        .start(&step_name, &ack, &known, Duration::MAX, now)
        .expect("extreme lease and u32::MAX attempt must not panic");
    let started_row = book.rows().get(&step_name).unwrap();
    assert_eq!(started_row.attempt, u32::MAX);
    assert!(matches!(
        started_row.state,
        StepState::Running { until } if until == DateTime::<Utc>::MAX_UTC
    ));

    let _ = book.record(
        &order,
        Err(StepFailure {
            reason: Code::fixed("still_down"),
        }),
        DateTime::<Utc>::MAX_UTC,
    );
    let failed_row = book.rows().get(&step_name).unwrap();
    assert_eq!(failed_row.failures, u32::MAX);
    assert!(matches!(
        failed_row.state,
        StepState::Failed { retry_at, .. } if retry_at == DateTime::<Utc>::MAX_UTC
    ));
}

#[test]
fn consent_accept_and_pending_survive_boundary_timestamps() {
    let key = DocumentKey {
        organization: None,
        code: Code::fixed("privacy"),
    };
    let lang = Language::new("en").unwrap();
    let text = Text {
        language: lang.clone(),
        digest: TextDigest::of(b"privacy text"),
        link: TextLink::new("https://example.org/privacy").unwrap(),
    };
    let new_ver = NewVersion {
        label: VersionLabel::new("v1").unwrap(),
        in_force_from: sample_time(),
        accept_again: true,
        lasts_days: Some(365),
        texts: vec![text],
    };
    let empty = Document::empty(key.clone());
    let published = match empty.publish(new_ver).unwrap() {
        Published::New(v) | Published::Repeated(v) => v,
    };
    let doc = Document::load(key, vec![published]).unwrap();
    let consents = Consents::nobody();
    let acceptance = Acceptance {
        request: Uuid::now_v7(),
        version: 1,
        language: lang,
        method: Code::fixed("web"),
        speaker: Speaker::Person,
    };
    let rows = consents
        .accept(&doc, &acceptance, DateTime::<Utc>::MAX_UTC)
        .expect("accepting near MAX_UTC must saturate instead of panicking");
    assert!(matches!(
        rows.entries[0].statement,
        Statement::Accepted {
            lasts_until: Some(until),
            ..
        } if until == DateTime::<Utc>::MAX_UTC
    ));

    let pending_key = PendingSecret::generate().key();
    assert!(Pending::begin(pending_key, DateTime::<Utc>::MAX_UTC, Duration::hours(1)).is_err());
}

#[test]
fn refresh_rotation_at_counter_ceiling_and_extreme_clock_skew_never_panics() {
    let ring = SealingKeyRing::new(SealingKey::from_bytes("seal-v1", [7; 32]).unwrap());
    let now = sample_time();
    let mut stored = RefreshRow::open(
        Uuid::now_v7(),
        "https://a.example".to_owned(),
        &OsEntropy,
        now,
    )
    .unwrap()
    .stored()
    .clone();
    stored.counter = i64::MAX - 1;
    let row = RefreshRow::from_stored(stored).unwrap();
    let token = row.issue(&ring).unwrap();
    let parsed = RefreshToken::parse(&token).unwrap();
    let verified = row.verify(&parsed, &ring, "https://a.example").unwrap();

    // Must not produce an unreloadable counter == i64::MAX or panic on a subsequent rotation.
    let decision = verified.decide(&RefreshLimits::default(), now);
    match decision {
        RefreshDecision::Refused(RefreshRefusal::Closed) => {}
        RefreshDecision::Rotate(next) => {
            let next_token = next.issue(&ring).unwrap();
            let next_parsed = RefreshToken::parse(&next_token).unwrap();
            let next_verified = next
                .verify(&next_parsed, &ring, "https://a.example")
                .unwrap();
            assert!(matches!(
                next_verified.decide(&RefreshLimits::default(), now),
                RefreshDecision::Refused(RefreshRefusal::Closed)
            ));
        }
        other => panic!("unexpected decision at counter ceiling: {other:?}"),
    }

    // Extreme backward clock skew must not panic in `elapsed.abs()`.
    let mut skew_stored = RefreshRow::open(
        Uuid::now_v7(),
        "https://a.example".to_owned(),
        &OsEntropy,
        now,
    )
    .unwrap()
    .stored()
    .clone();
    skew_stored.counter = 2;
    skew_stored.rotated_at = DateTime::<Utc>::MAX_UTC;
    let skew_row = RefreshRow::from_stored(skew_stored.clone()).unwrap();
    skew_stored.counter = 1;
    let prev_row = RefreshRow::from_stored(skew_stored).unwrap();
    let prev_token = prev_row.issue(&ring).unwrap();
    let prev_parsed = RefreshToken::parse(&prev_token).unwrap();
    let prev_verified = skew_row
        .verify(&prev_parsed, &ring, "https://a.example")
        .unwrap();
    let _ = prev_verified.decide(&RefreshLimits::default(), DateTime::<Utc>::MIN_UTC);
}

#[test]
fn boundary_timestamps_across_privacy_letters_recovery_keys_and_access_keys_never_panic() {
    let max = DateTime::<Utc>::MAX_UTC;
    let min = DateTime::<Utc>::MIN_UTC;

    assert_eq!(ErasureJurisdiction::GdprArt17.default_deadline(max), max);
    assert_eq!(
        ErasureJurisdiction::KzLaw94VArt18.default_deadline(max),
        max
    );
    assert_eq!(ErasureJurisdiction::RuFz152Art21.default_deadline(max), max);

    let letter = SecurityLetter {
        id: Uuid::now_v7(),
        person_id: Uuid::now_v7(),
        recipient: Email::parse("alice@example.org").unwrap(),
        locale: None,
        event: SecurityEvent::NewDevice,
        detail: None,
        at: max,
        until: None,
        site: None,
        device: None,
        place: Vec::new(),
        failures: 3,
    };
    assert_eq!(letter.next_try(max), max);

    let _proof = AddressProof::new(
        Uuid::now_v7(),
        &Contact::Email(Email::parse("alice@example.org").unwrap()),
        max,
    );
    let _pass = RecoveryPass::new(
        Uuid::now_v7(),
        Uuid::now_v7(),
        RecoveryOrigin::OwnContact {
            contact_id: Uuid::now_v7(),
        },
        None,
        max,
    );

    let org = Uuid::now_v7();
    let svc_id = Uuid::now_v7();
    let holder = HolderKeys::new(
        Holder::Service {
            organization: org,
            service: svc_id,
        },
        HolderStatus::Active,
        Vec::new(),
    )
    .unwrap();
    let issued = holder
        .issue(Uuid::now_v7(), None, Actor::System, sample_time())
        .unwrap();
    let holder_with_key = HolderKeys::new(
        Holder::Service {
            organization: org,
            service: svc_id,
        },
        HolderStatus::Active,
        vec![issued.row.clone()],
    )
    .unwrap();
    let replaced = holder_with_key
        .replace(
            issued.row.id,
            Uuid::now_v7(),
            None,
            Duration::days(1),
            Actor::System,
            max,
        )
        .expect("replace near MAX_UTC must saturate");
    assert_eq!(replaced.old_end.works_until, max);

    let presented = PresentedKey::parse(issued.key.text.expose_secret()).unwrap();
    let mut stored_key = StoredKey {
        row: issued.row.clone(),
        digest: issued.key.digest,
        holder_status: HolderStatus::Active,
    };
    stored_key.row.last_used_at = Some(max);
    let admitted = check_key(
        &presented,
        Some(&stored_key),
        Door::Public,
        max - TimeDelta::seconds(10),
    )
    .expect("check_key with last_used_at == MAX_UTC must not panic");
    assert!(admitted.used_at.is_none());

    let service = ServiceRow {
        id: svc_id,
        organization: org,
        client_id: "billing".to_owned(),
        status: HolderStatus::Active,
        audiences: BTreeSet::new(),
        token_secs: 300,
        refuse_tokens_until: None,
    };
    let far_key = KeyRow {
        expires_at: Some(max),
        ..issued.row
    };
    let tok = service
        .token(
            Caller::Service {
                organization: org,
                service: svc_id,
                key: far_key.id,
            },
            &far_key,
            None,
            min,
        )
        .expect("service token with wide span must not panic");
    assert_eq!(tok.lifetime, Duration::seconds(300));

    let k1 = Ed25519KeyPair::generate_for_domain("k1", KeyDomain::AccessJwt).unwrap();
    let k2 = Ed25519KeyPair::generate_for_domain("k2", KeyDomain::AccessJwt).unwrap();
    let mut ring = Ed25519KeyRing::new(k1);
    let persisted = SigningKeyMetadata {
        kid: k2.kid().to_owned(),
        domain: KeyDomain::AccessJwt,
        public_x_b64: k2.public_key_base64url(),
        state: KeyState::Staged,
        set_generation: 2,
        created_at: max,
        promoted_at: None,
        retired_at: None,
        revoked_at: None,
    };
    ring.offer_signing_key(k2).unwrap();
    ring.reconcile_persisted_metadata(&[persisted]).unwrap();
    assert_eq!(ring.next_key_starts_at(), Some(max));
    assert!(matches!(
        ring.signing_status(),
        SigningStatus::Active | SigningStatus::Retired { .. } | SigningStatus::Waiting { .. }
    ));
}
