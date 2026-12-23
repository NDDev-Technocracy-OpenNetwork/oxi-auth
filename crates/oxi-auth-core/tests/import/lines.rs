//! Lines of the server command.

use std::collections::BTreeSet;

use oxi_auth_core::contact::ContactError;
use oxi_auth_core::import::{
    ImportAdapter, ImportAnswer, ImportBatchReport, ImportLine, ImportRefusal, ImportReportCounts,
    ImportResult, ImportedPerson, ImportedState, LineRefusal, Note, Part, SignInOutlook, Standing,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn full() -> Value {
    json!({
        "v": 1,
        "id": Uuid::from_u128(7),
        "state": "active",
        "name": null,
        "locale": null,
        "created_at": "2021-03-04T09:00:00Z",
        "contacts": [
            { "kind": "email", "value": "dana@example.org", "proved_at": null },
            { "kind": "phone", "value": "8 771 000 99 98", "proved_at": "2021-03-04T09:00:00Z" },
            { "kind": "email", "value": "old@example.org", "use": "former",
              "proved_at": "2021-03-04T09:00:00Z" },
            { "kind": "email", "value": crate::test_text::get("import_contact"), "proved_at": null },
        ],
        "password_hash": "!erased:1",
        "memberships": [],
        "consents": [],
    })
}

/// `None` when it does not even have the right fields.
fn read(line: Value) -> Option<Result<ImportedPerson, LineRefusal>> {
    let line: ImportLine = serde_json::from_value(line).ok()?;
    Some(line.into_person("KZ".parse().unwrap()))
}

#[test]
fn a_line_becomes_a_person_and_what_does_not_fit_is_named() {
    let person = read(full()).unwrap().unwrap();
    let keys: Vec<&str> = person.contacts.iter().map(|c| c.contact.key()).collect();
    assert_eq!(
        keys,
        ["dana@example.org", "+77710009998", "old@example.org"]
    );
    assert_eq!(person.contacts[0].standing, Standing::Typed);
    assert!(matches!(
        person.contacts[2].standing,
        Standing::Former { .. }
    ));
    assert!(person.password.is_none());
    let why = ContactError::EmailNameNotLatin;
    let left_out = [Note::AddressNotAccepted { why }, Note::PasswordNotAccepted];
    assert_eq!(person.left_out, left_out);
}

#[test]
fn a_forgotten_or_unknown_field_refuses_the_line() {
    for field in [
        "name",
        "locale",
        "created_at",
        "contacts",
        "password_hash",
        "memberships",
        "consents",
    ] {
        let mut line = full();
        line.as_object_mut().unwrap().remove(field);
        let refused = read(line).unwrap().unwrap_err();
        assert_eq!(refused, LineRefusal::MissingField { field });
    }
    for (field, value) in [("surname", json!("x")), ("state", json!("leaving"))] {
        let mut line = full();
        line[field] = value;
        assert!(read(line).is_none(), "{field}");
    }
    let mut line = full();
    line["contacts"][0]
        .as_object_mut()
        .unwrap()
        .remove("proved_at");
    assert!(read(line).is_none());
    let mut line = full();
    line["v"] = json!(2);
    assert_eq!(
        read(line).unwrap().unwrap_err(),
        LineRefusal::UnknownVersion
    );
    let mut line = full();
    line["name"] = json!("zero \0 byte");
    let field = "name";
    assert_eq!(
        read(line).unwrap().unwrap_err(),
        LineRefusal::WrongText { field }
    );
    let mut line = full();
    line["contacts"][2]["proved_at"] = json!(null);
    assert_eq!(
        read(line).unwrap().unwrap_err(),
        LineRefusal::FormerNotProved
    );
}

#[test]
fn a_merged_and_an_erased_person_have_only_a_number() {
    let into = Uuid::from_u128(8);
    for (state, expected) in [
        (json!("erased"), ImportedState::Erased),
        (
            json!({ "merged": { "into": into } }),
            ImportedState::Merged { into },
        ),
    ] {
        let line = json!({ "v": 1, "id": Uuid::from_u128(7), "state": state });
        assert_eq!(read(line.clone()).unwrap().unwrap().state, expected);
        for field in [
            "name",
            "locale",
            "created_at",
            "contacts",
            "password_hash",
            "password_version",
            "memberships",
            "consents",
        ] {
            let mut extra = line.clone();
            extra[field] = Value::Null;
            assert_eq!(
                read(extra).unwrap().unwrap_err(),
                LineRefusal::ExtraField { field }
            );
        }
        let mut line = full();
        line["state"] = state;
        let refused = read(line).unwrap().unwrap_err();
        assert_eq!(refused, LineRefusal::ExtraField { field: "name" });
    }
}

#[test]
fn a_leaving_person_requires_valid_dates_and_full_data() {
    let asked_at = "2021-03-04T09:00:00Z";
    let until = "2021-04-03T09:00:00Z";
    let mut line = full();
    line["state"] = json!({ "leaving": { "asked_at": asked_at, "until": until } });
    let person = read(line.clone()).unwrap().unwrap();
    assert_eq!(
        person.state,
        ImportedState::Leaving {
            asked_at: asked_at.parse().unwrap(),
            until: until.parse().unwrap(),
        }
    );
    assert_eq!(person.contacts.len(), 3);

    // Zero grace (asked_at == until) is allowed.
    let mut zero_grace = full();
    zero_grace["state"] = json!({ "leaving": { "asked_at": asked_at, "until": asked_at } });
    assert!(read(zero_grace).unwrap().is_ok());

    // Return date before request date is refused.
    let mut inverted = full();
    inverted["state"] = json!({ "leaving": { "asked_at": until, "until": asked_at } });
    assert_eq!(
        read(inverted).unwrap().unwrap_err(),
        LineRefusal::ReturnBeforeRequest
    );

    // A leaving person still carries full data (they can come back via give_back).
    line.as_object_mut().unwrap().remove("contacts");
    assert_eq!(
        read(line).unwrap().unwrap_err(),
        LineRefusal::MissingField { field: "contacts" }
    );
}

#[test]
fn universal_adapter_and_structured_batch_report_classify_dry_run_conflicts_and_errors() {
    // 1. Built-in `v = 1` line implements `ImportAdapter`, and password policy rejects bcrypt.
    let mut bcrypt_line = full();
    bcrypt_line["password_hash"] =
        json!("$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234");
    let parsed_line: ImportLine = serde_json::from_value(bcrypt_line).unwrap();
    let expected_id = Uuid::from_u128(7);
    assert_eq!(parsed_line.person_id(), expected_id);
    let person = parsed_line
        .into_imported_person("KZ".parse().unwrap())
        .unwrap();
    assert!(person.password.is_none());
    assert!(person.left_out.contains(&Note::PasswordNotAccepted));

    // 2. Structured batch report separates conflicts vs errors and keeps `created == 0` in dry-run.
    let mut counts = ImportReportCounts::default();
    counts.record_answer(&ImportAnswer::Done {
        result: ImportResult::Created,
        kept: BTreeSet::new(),
        left_out: vec![Note::PasswordNotAccepted],
        outlook: SignInOutlook::CodeOnly,
    });
    counts.record_answer(&ImportAnswer::Done {
        result: ImportResult::Updated,
        kept: BTreeSet::from([Part::Name]),
        left_out: Vec::new(),
        outlook: SignInOutlook::Password,
    });
    counts.record_answer(&ImportAnswer::Done {
        result: ImportResult::Unchanged,
        kept: BTreeSet::new(),
        left_out: Vec::new(),
        outlook: SignInOutlook::Password,
    });
    counts.record_answer(&ImportAnswer::Refused(ImportRefusal::AddressTaken {
        person: Uuid::from_u128(1),
    }));
    counts.record_answer(&ImportAnswer::Refused(ImportRefusal::NumberTaken));
    counts.record_answer(&ImportAnswer::Refused(ImportRefusal::UnknownOrganization {
        organization: Uuid::from_u128(2),
    }));
    counts.record_refusal_code("missing_field");

    let batch_id = Uuid::now_v7();
    let dry = ImportBatchReport::new(Some(batch_id), true, 7, counts.clone());
    assert_eq!(dry.batch_id, None);
    assert!(dry.dry_run);
    assert!(!dry.written);
    assert_eq!(dry.would_create, 1);
    assert_eq!(dry.would_update, 1);
    assert_eq!(dry.created, 0);
    assert_eq!(dry.updated, 0);
    assert_eq!(dry.already_imported, 1);
    assert_eq!(dry.unchanged, 1);
    assert_eq!(dry.conflicts, 2);
    assert_eq!(dry.errors, 2);
    assert_eq!(dry.skipped, 4);
    assert_eq!(dry.left_out.get("password_not_accepted"), Some(&1));

    let real = ImportBatchReport::new(Some(batch_id), false, 7, counts);
    assert_eq!(real.batch_id, Some(batch_id));
    assert!(!real.dry_run);
    assert!(real.written);
    assert_eq!(real.created, 1);
    assert_eq!(real.updated, 1);
    assert_eq!(real.would_create, 1);
    assert_eq!(real.would_update, 1);
}
