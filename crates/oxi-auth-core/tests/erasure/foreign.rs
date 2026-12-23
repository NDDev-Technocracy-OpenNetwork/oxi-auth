//! Two synthetic lines from a journal with its own schema. The adapter must preserve
//! unknown fields and nullable identifiers and skip the external confirmation.

use std::collections::BTreeMap;

use oxi_auth_core::erasure::{
    Acknowledged, Code, ForeignLine, JournalLine, LineError, Receipt, Recovery, replay,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::support::{at, code};

// The MACs are placeholders. The confirmation links to the SHA-256 of the first line.
const ERASURE: &str = r#"{"erasure_id":"00000000-0000-4000-8000-000000000015","external_systems":["archive"],"key_id":"test-key","kind":"erasure","mac":"abababababababababababababababababababababababababababababababab","organization_id":"00000000-0000-4000-8000-000000000016","origin":"batch","prev_sha256":"0000000000000000000000000000000000000000000000000000000000000000","scope":["cache","documents","index","metrics","storage"],"search_identity_id":null,"seq":1,"subject_id":"00000000-0000-4000-8000-000000000017","subject_kind":"member","telemetry_identity_id":"00000000-0000-4000-8000-000000000018","ts":"2030-01-02T03:04:05.123Z","v":1}"#;
const CONFIRMATION: &str = r#"{"erasure_id":"00000000-0000-4000-8000-000000000015","key_id":"test-key","kind":"external_deleted","mac":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","organization_id":"00000000-0000-4000-8000-000000000016","prev_sha256":"60babbf48d70960d126c5ab60b003604aec8a1d15a6cfeedde23e5c9211e7c84","seq":2,"system":"archive","ts":"2030-01-02T03:05:05.456Z","v":1}"#;

const NUMBERS: [&str; 3] = [
    "organization_id",
    "telemetry_identity_id",
    "search_identity_id",
];

/// The adapter passes only erasures to the replay engine.
fn translate(text: &str) -> Option<JournalLine> {
    let mut fields: Map<String, Value> = serde_json::from_str(text).unwrap();
    if fields["kind"] != "erasure" {
        return None;
    }
    let mut text = |name: &str| fields.remove(name).unwrap().as_str().unwrap().to_owned();
    let number = |text: String| Uuid::parse_str(&text).unwrap();
    let (erasure, person) = (number(text("erasure_id")), number(text("subject_id")));
    let (people, origin) = (code(&text("subject_kind")), code(&text("origin")));
    let sealed_at = text("ts").parse().unwrap();
    let numbers: BTreeMap<Code, Option<Uuid>> = NUMBERS
        .iter()
        .map(|name| {
            let value = fields.remove(*name).unwrap();
            (code(name), value.as_str().map(|text| text.parse().unwrap()))
        })
        .collect();
    Some(JournalLine::from(ForeignLine {
        erasure,
        people,
        person,
        // This schema has no field for joined records.
        joined: None,
        sealed_at,
        origin,
        project: BTreeMap::from([(person, numbers)]),
        rest: fields,
    }))
}

fn translate_back(line: &JournalLine) -> Value {
    let mut fields = line.rest().clone();
    let time = line
        .sealed_at()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    fields.insert("ts".into(), time.into());
    fields.insert("erasure_id".into(), line.erasure().to_string().into());
    fields.insert("subject_id".into(), line.person().to_string().into());
    fields.insert("subject_kind".into(), line.people().as_str().into());
    fields.insert("origin".into(), line.origin().as_str().into());
    for (name, value) in &line.project()[&line.person()] {
        let value = value.map_or(Value::Null, |number| number.to_string().into());
        fields.insert(name.as_str().to_owned(), value);
    }
    Value::Object(fields)
}

#[test]
fn an_erasure_survives_translation_and_storage() {
    let line = translate(ERASURE).expect("an erasure");
    let there: Value = serde_json::from_str(ERASURE).unwrap();
    let confirmation: Value = serde_json::from_str(CONFIRMATION).unwrap();
    assert_eq!(confirmation["erasure_id"], there["erasure_id"]);
    assert_eq!(confirmation["system"], there["external_systems"][0]);
    assert_eq!(
        confirmation["prev_sha256"],
        hex::encode(Sha256::digest(ERASURE))
    );
    assert_eq!(translate_back(&line), there);
    assert_eq!(translate(CONFIRMATION), None, "a line of another kind");

    // The same after the module has stored it.
    let stored = JournalLine::from_json(&line.to_json().unwrap()).unwrap();
    assert_eq!(translate_back(&stored), there);
    let receipt = Receipt {
        erasure: stored.erasure(),
        line: line.digest().unwrap(),
        stored_at: at(0),
    };
    assert!(Acknowledged::new(stored, receipt).is_ok());
}

#[test]
fn an_optional_field_reaches_the_steps_too() {
    let mut fields: Value = serde_json::from_str(ERASURE).unwrap();
    fields["subject_digest"] = json!("ab".repeat(32));
    let line = translate(&fields.to_string()).unwrap();
    assert_eq!(line.rest()["subject_digest"], fields["subject_digest"]);
    assert_eq!(translate_back(&line), fields);
}

#[test]
fn a_foreign_line_is_replayed_like_an_own_one() {
    let line = translate(ERASURE).unwrap();
    let recovery = Recovery::begin(Uuid::from_u128(9), at(0), at(1));
    let applied = replay(&line, None, None, &[], &recovery, at(1))
        .unwrap()
        .unwrap();
    assert_eq!(applied.book.people(), [line.person()]);
    assert_eq!(applied.erasure.id, line.erasure());
}

#[test]
fn only_numbers_and_short_names_get_into_a_line() {
    for text in [
        "",
        "+12025550100",
        "unit@journal.test",
        crate::test_text::get("foreign_label"),
        "Unpaid",
        "7days",
        "two words",
        &"a".repeat(65),
    ] {
        assert!(Code::new(text).is_err(), "{text}");
    }
    assert!(Code::new("a".repeat(64)).is_ok());
    let line = json!({
        "format": 1, "erasure": Uuid::nil(), "people": "reader", "person": Uuid::nil(),
        "joined": [], "sealed_at": at(0), "origin": "oxi-auth",
        "project": { Uuid::nil().to_string(): { "phone": "+12025550100" } }
    });
    let read = JournalLine::from_json(&line.to_string());
    assert!(matches!(read, Err(LineError::Damaged(_))));
}

#[test]
fn an_unknown_version_is_an_error_and_an_unknown_field_is_kept() {
    let line = translate(ERASURE).unwrap();
    let mut raw: Value = serde_json::from_str(&line.to_json().unwrap()).unwrap();
    raw["later_field"] = json!([1, 2]);
    let read = JournalLine::from_json(&raw.to_string()).unwrap();
    assert_eq!(read.rest()["later_field"], json!([1, 2]));
    raw["format"] = json!(2);
    assert_eq!(
        JournalLine::from_json(&raw.to_string()),
        Err(LineError::UnknownFormat { found: "2".into() })
    );
    for broken in ["", "{}", "[]", r#"{"format":1}"#] {
        assert!(
            matches!(JournalLine::from_json(broken), Err(LineError::Damaged(_))),
            "{broken}"
        );
    }
}

#[test]
fn line_errors_never_echo_raw_untrusted_text_or_pii() {
    let pii = "private.field@journal.test";
    let bad_format = json!({ "format": pii }).to_string();
    let err = JournalLine::from_json(&bad_format).unwrap_err();
    assert_eq!(
        err,
        LineError::UnknownFormat {
            found: "string".to_owned()
        }
    );
    assert!(!err.to_string().contains(pii), "{err}");

    let bad_uuid = json!({
        "format": 1,
        "erasure": pii,
        "people": "reader",
        "person": Uuid::nil(),
        "joined": [],
        "sealed_at": at(0),
        "origin": "oxi-auth",
        "project": {}
    })
    .to_string();
    let err = JournalLine::from_json(&bad_uuid).unwrap_err();
    assert!(matches!(err, LineError::Damaged(_)), "{err:?}");
    assert!(!err.to_string().contains(pii), "{err}");
}
