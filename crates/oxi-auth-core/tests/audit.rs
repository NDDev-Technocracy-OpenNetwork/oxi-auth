//! What may and what may not get into the audit log.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditCursor, AuditEntry, AuditError, AuditResult,
    AuditSubject, AuthAuditAction, Authorship, Detail, MAX_AUDIT_TIMESTAMP_MICROS,
    MIN_AUDIT_TIMESTAMP_MICROS, is_valid_audit_timestamp,
};
use oxi_auth_core::delegation::Actor;
use oxi_auth_core::rights::Source;
use uuid::Uuid;

fn id(number: u128) -> Uuid {
    Uuid::from_u128(number)
}

fn code(text: &str) -> AuditCode {
    AuditCode::try_from(text).expect("a code")
}

fn entry(actor: AuditActor) -> AuditEntry {
    let opened = ActionCode::of_project("cases.opened").expect("an action");
    let now = DateTime::from_timestamp_nanos(1_766_400_000_123_456_789);
    AuditEntry::new(id(1), opened, AuditResult::Done, actor, now)
}

#[test]
fn a_code_has_no_room_for_a_text_an_address_or_a_name() {
    for good in ["cases.view", "invalid_credentials", "p-1:2"] {
        assert_eq!(code(good).as_str(), good);
    }
    let long = "a".repeat(101);
    for wrong in [
        "",
        "Ivan",
        "he left",
        "unit@audit.test",
        "+7701",
        crate::test_text::get("short_name"),
        &long,
    ] {
        assert_eq!(
            AuditCode::try_from(wrong),
            Err(AuditError::NotACode),
            "{wrong}"
        );
    }
    for wrong in ["unit@audit.test", "Test Subject", "+12025550100", ""] {
        let subject = AuditSubject::new("case", wrong);
        assert_eq!(subject, Err(AuditError::BadSubject), "{wrong}");
    }
    assert!(AuditSubject::new("case", "019b4c1e-7a55:A.1").is_ok());
}

#[test]
fn a_project_names_its_actions_and_not_those_of_the_module() {
    assert!(ActionCode::of_project("cases.file.opened").is_ok());
    let reserved = ActionCode::of_project("auth.login_failed");
    assert_eq!(reserved, Err(AuditError::Reserved));
    for wrong in [
        "opened",
        "cases.",
        ".opened",
        "cases..opened",
        "Cases.opened",
        "cases opened",
    ] {
        assert_eq!(
            ActionCode::of_project(wrong),
            Err(AuditError::NotAnAction),
            "{wrong}"
        );
    }
}

/// The database refuses a word that is not a code, and then the entry would be lost.
#[test]
fn every_action_of_the_module_is_a_code() {
    let source = include_str!("../src/audit.rs");
    let names = source
        .split_once("impl AuthAuditAction")
        .expect("the names")
        .1;
    let names = names.split_once("\n}\n").expect("the end of the names").0;
    let words: Vec<&str> = names.split('"').skip(1).step_by(2).collect();
    assert!(words.len() > 30, "{words:?}");
    for word in words {
        assert!(
            ActionCode::of_project(&format!("x.{word}")).is_ok(),
            "{word}"
        );
    }
    let action = ActionCode::from(AuthAuditAction::OAuthStarted);
    assert_eq!(action.as_str(), "auth.oauth_started");
}

#[test]
fn what_operator_does_is_left_to_the_operator() {
    let oxi = Authorship::from(&Actor::Operator { key: id(9) });
    assert_eq!(oxi, Authorship::LeftToOperator);
    let agent = Actor::Agent {
        agent: id(4),
        delegator: id(5),
        delegation: id(6),
        generation: 3,
    };
    let recorded = AuditActor::Agent {
        agent: id(4),
        delegator: id(5),
        delegation: id(6),
    };
    assert_eq!(Authorship::from(&agent), Authorship::Recorded(recorded));
    for (actor, recorded) in [
        (
            Actor::Person { person: id(2) },
            AuditActor::Person { person: id(2) },
        ),
        (
            Actor::Service { service: id(3) },
            AuditActor::Service { service: id(3) },
        ),
        (Actor::System, AuditActor::System),
    ] {
        assert_eq!(Authorship::from(&actor), Authorship::Recorded(recorded));
    }
    // That its key was issued or revoked is written, as an act of the module itself.
    for action in [
        AuthAuditAction::OperatorKeyIssued,
        AuthAuditAction::OperatorKeyReplaced,
        AuthAuditAction::OperatorKeyRevoked,
    ] {
        let now = Utc::now();
        let entry = AuditEntry::new(
            id(1),
            action.into(),
            AuditResult::Done,
            AuditActor::System,
            now,
        )
        .with_detail(code("key"), Detail::Id(id(9)))
        .expect("a short entry");
        assert_eq!(entry.details_json()["key"], id(9).to_string());
    }
}

#[test]
fn an_entry_keeps_microseconds_and_a_ground_or_a_missing_permission() {
    let person = AuditActor::Person { person: id(2) };
    assert_eq!(entry(person).at().timestamp_subsec_nanos(), 123_456_000);
    let allowed = entry(person).on_ground(code("cases.view"), Source::Personal { row: id(7) });
    assert_eq!(allowed.ground, Some(Source::Personal { row: id(7) }));
    let refused = allowed
        .without(code("cases.edit"))
        .because(code("not_granted"));
    assert_eq!(
        (refused.permission, refused.ground),
        (Some(code("cases.edit")), None)
    );
}

#[test]
fn details_are_codes_and_numbers_and_not_too_many() {
    let small = entry(AuditActor::System)
        .with_detail(code("count"), Detail::Number(3))
        .and_then(|entry| entry.with_detail(code("first"), Detail::Flag(true)))
        .and_then(|entry| entry.with_detail(code("added"), Detail::Codes(vec![code("cases.view")])))
        .expect("a short entry");
    let expected = serde_json::json!({"added": ["cases.view"], "count": 3, "first": true});
    assert_eq!(small.details_json(), expected);
    let many = vec![code(&"a".repeat(100)); 50];
    let long = small.with_detail(code("many"), Detail::Codes(many));
    assert_eq!(long, Err(AuditError::TooLong));
}

#[test]
fn action_parse_accepts_module_and_project_actions_for_filtering() {
    for good in [
        "auth.login_failed",
        "auth.operator_key_issued",
        "cases.opened",
        "cases.file.opened_2",
    ] {
        assert_eq!(ActionCode::parse(good).unwrap().as_str(), good);
    }
    let too_long = format!("a.{}", "b".repeat(100));
    for bad in [
        "",
        "opened",
        "auth.",
        ".login",
        "auth..login",
        "Auth.login",
        "auth.login failed",
        &too_long,
    ] {
        assert_eq!(
            ActionCode::parse(bad),
            Err(AuditError::NotAnAction),
            "{bad}"
        );
    }
}

#[test]
fn cursor_round_trips_microseconds_and_rejects_malformed_text() {
    let min_at = DateTime::from_timestamp_micros(MIN_AUDIT_TIMESTAMP_MICROS).unwrap();
    let max_at = DateTime::from_timestamp_micros(MAX_AUDIT_TIMESTAMP_MICROS).unwrap();
    assert_eq!(min_at.to_rfc3339(), "0001-01-01T00:00:00+00:00");
    assert_eq!(max_at.to_rfc3339(), "9999-12-31T23:59:59.999999+00:00");
    assert!(is_valid_audit_timestamp(min_at));
    assert!(is_valid_audit_timestamp(max_at));
    assert!(!is_valid_audit_timestamp(
        DateTime::from_timestamp_micros(MIN_AUDIT_TIMESTAMP_MICROS - 1).unwrap()
    ));
    assert!(!is_valid_audit_timestamp(
        DateTime::from_timestamp_micros(MAX_AUDIT_TIMESTAMP_MICROS + 1).unwrap()
    ));

    let moments = [
        min_at,
        max_at,
        DateTime::from_timestamp_micros(1_766_400_000_123_456).unwrap(),
        DateTime::from_timestamp_micros(0).unwrap(),
        DateTime::from_timestamp_micros(-1_000_001).unwrap(),
    ];
    for at in moments {
        let cursor = AuditCursor {
            at,
            id: Uuid::now_v7(),
        };
        let encoded = cursor.encode();
        assert_eq!(AuditCursor::decode(&encoded), Ok(cursor), "{encoded}");
    }
    let below_min = format!(
        "{}.019b4c1e-7a55-7c3f-8a01-000000000000",
        MIN_AUDIT_TIMESTAMP_MICROS - 1
    );
    let above_max = format!(
        "{}.019b4c1e-7a55-7c3f-8a01-000000000000",
        MAX_AUDIT_TIMESTAMP_MICROS + 1
    );
    let oversized = format!("1766400000000000.{}", "a".repeat(256));
    for bad in [
        "",
        "12345",
        "notanumber.019b4c1e-7a55-7c3f-8a01-000000000000",
        "12345.not-a-uuid",
        "9223372036854775807.019b4c1e-7a55-7c3f-8a01-000000000000",
        "12345.019b4c1e-7a55-7c3f-8a01-000000000000.extra",
        "+12345.019b4c1e-7a55-7c3f-8a01-000000000000",
        "-0.019b4c1e-7a55-7c3f-8a01-000000000000",
        "00123.019b4c1e-7a55-7c3f-8a01-000000000000",
        "12345.019B4C1E-7A55-7C3F-8A01-000000000000",
        "12345.019b4c1e7a557c3f8a01000000000000",
        "12345.{019b4c1e-7a55-7c3f-8a01-000000000000}",
        &below_min,
        &above_max,
        &oversized,
    ] {
        assert_eq!(
            AuditCursor::decode(bad),
            Err(AuditError::BadCursor),
            "{bad}"
        );
    }
}
