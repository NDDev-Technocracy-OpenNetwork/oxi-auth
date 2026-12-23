//! Contract tests guarding domain inputs and passwords against DoS, control/bidi injection,
//! and Unicode/case canonicalization bypasses.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_auth_core::audit::{ActionCode, AuditCode, AuditError, AuditSubject};
use oxi_auth_core::contact::{
    Contact, ContactError, DefaultCountry, Email, MAX_CONTACT_INPUT_BYTES, Phone,
};
use oxi_auth_core::delegation::{KeyError, SubjectKey, SubjectName};
use oxi_auth_core::dto::WorkSubject;
use oxi_auth_core::oauth::SuggestedName;
use oxi_auth_core::password::{
    Argon2Policy, MAX_PASSWORD_BYTES, PasswordCheck, PasswordEnrollmentContext, PasswordGate,
    PasswordHasher, normalize_password_nfc, unicode_forms,
};
use oxi_auth_core::people::{NewName, NewPerson, validate_display_name, validate_locale};
use oxi_auth_core::ports::{
    BreachChecker, BreachListKind, BreachLookup, DynBreachChecker, NewAgent, NewOrganization,
    NewPersonal, PlaceSpec, validate_personal_reason, validate_role_name,
};
use oxi_auth_core::rights::{
    CatalogError, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, PersonalEffect,
    PlacePath, Scope,
};
use oxi_auth_core::text::{
    MAX_AGENT_NAME_CHARS, MAX_DISPLAY_NAME_CHARS, MAX_PLACE_KIND_CHARS, MAX_PLACE_NAME_CHARS,
    MAX_REASON_CHARS, MAX_ROLE_NAME_CHARS, check_optional_single_line, check_single_line,
};
use oxi_auth_core::totp::{RecoveryCodeSet, TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use uuid::Uuid;

fn country(code: &str) -> DefaultCountry {
    code.parse().expect("valid ISO country code")
}

/// Every control/line-break/bidi character class that must never sneak into single-line inputs.
const DANGEROUS_CHARS: &[(char, &str)] = &[
    ('\0', "NUL"),
    ('\r', "CR"),
    ('\n', "LF"),
    ('\t', "TAB"),
    ('\u{000b}', "VT"),
    ('\u{000c}', "FF"),
    ('\u{001b}', "ESC"),
    ('\u{007f}', "DEL"),
    ('\u{0085}', "NEL"),
    ('\u{2028}', "LINE SEPARATOR"),
    ('\u{2029}', "PARAGRAPH SEPARATOR"),
    ('\u{202e}', "RLO bidi override"),
    ('\u{202d}', "LRO bidi override"),
    ('\u{202b}', "RLE bidi embedding"),
    ('\u{2066}', "LRI bidi isolate"),
    ('\u{2067}', "RLI bidi isolate"),
    ('\u{2068}', "FSI bidi isolate"),
    ('\u{2069}', "PDI bidi isolate"),
    ('\u{061c}', "ALM bidi mark"),
];

struct AlwaysCleanBreachChecker;

impl BreachChecker for AlwaysCleanBreachChecker {
    async fn lookup(&self, _password: &SecretString) -> AuthResult<BreachLookup> {
        Ok(BreachLookup::NotListed)
    }

    fn list_kind(&self) -> BreachListKind {
        BreachListKind::Test
    }
}

#[test]
fn oversized_passwords_fail_fast_before_argon2id_and_nfc() {
    let hasher = PasswordHasher::new(Argon2Policy::owasp_default());
    let one_mb = SecretString::new("A".repeat(1024 * 1024));
    let just_over = SecretString::new("a".repeat(MAX_PASSWORD_BYTES + 1));
    let valid_phc = "$argon2id$v=19$m=19456,t=2,p=1$LWfeXXu26gQG/y2ZWsYNeg$+PXkRzltWAcIGoncixdl0zZsKlGQsc0byUh21eggsoY";

    assert!(matches!(
        normalize_password_nfc(&one_mb),
        Err(AuthError::InvalidPasswordInput(_))
    ));
    assert!(matches!(
        normalize_password_nfc(&just_over),
        Err(AuthError::InvalidPasswordInput(_))
    ));

    // Exact boundary (1024 bytes) still normalizes cleanly without silent truncation.
    let exact = SecretString::new("z".repeat(MAX_PASSWORD_BYTES));
    assert_eq!(
        normalize_password_nfc(&exact)
            .unwrap()
            .expose_secret()
            .len(),
        MAX_PASSWORD_BYTES
    );

    let started = Instant::now();
    assert!(matches!(
        hasher.verify_password(&one_mb, valid_phc),
        Err(AuthError::InvalidPasswordInput(_))
    ));
    assert!(matches!(
        hasher.check_sign_in(&one_mb, Some(valid_phc)).unwrap(),
        PasswordCheck::Refused
    ));
    assert!(matches!(
        hasher.check_sign_in(&one_mb, None).unwrap(),
        PasswordCheck::Refused
    ));
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "1 MiB password must be refused before Argon2id runs"
    );

    // Oversized decomposed password must not trigger unbounded NFC iteration in `unicode_forms`.
    let decomposed_oversized = SecretString::new("e\u{0301}".repeat(MAX_PASSWORD_BYTES));
    assert_eq!(
        unicode_forms(&decomposed_oversized),
        1,
        "oversized passwords are refused before hashing and must not normalize in unicode_forms"
    );
}

#[test]
fn password_gate_guards_oversized_and_nfkc_expansion_bombs_and_huge_terms() {
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(AlwaysCleanBreachChecker)),
        WeakPasswordList::builtin(),
    );

    // Sync poll helper (AlwaysCleanBreachChecker resolves on first poll without Tokio).
    let poll_now = |fut: std::pin::Pin<&mut dyn std::future::Future<Output = _>>| {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        match fut.poll(&mut cx) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => panic!("AlwaysCleanBreachChecker must not suspend"),
        }
    };

    let one_mb = SecretString::new("P".repeat(1024 * 1024));
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec!["alice@example.org"],
    };
    let mut fut = Box::pin(gate.admit(&one_mb, &ctx));
    assert!(matches!(
        poll_now(fut.as_mut()),
        Err(AuthError::InvalidPasswordInput(_))
    ));

    // NFKC expansion bomb (U+FDFA expands 1 -> 18 chars; 300 copies + varied bytes stay <= 1024B)
    // alongside a 256 KiB contextual term must finish quickly without CPU/memory DoS.
    let mut bomb = String::new();
    for i in 0..250_u32 {
        bomb.push('\u{fdfa}');
        bomb.push(char::from(b'a' + u8::try_from(i % 26).unwrap()));
    }
    assert!(bomb.len() <= MAX_PASSWORD_BYTES);
    let huge_term = "q".repeat(256 * 1024);
    let bomb_ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec![&huge_term],
    };
    let bomb_secret = SecretString::new(bomb);
    let started = Instant::now();
    let mut bomb_fut = Box::pin(gate.admit(&bomb_secret, &bomb_ctx));
    let _ = poll_now(bomb_fut.as_mut());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "NFKC bomb + huge contextual term took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn contacts_reject_whitespace_padding_dos_and_edge_or_interior_control_and_bidi() {
    let kz = country("KZ");

    // 1) Raw length cap must apply BEFORE trimming whitespace.
    let padded_email = format!("{}ivan@example.org", " ".repeat(MAX_CONTACT_INPUT_BYTES));
    assert_eq!(Email::parse(&padded_email), Err(ContactError::TooLong));

    let padded_phone = format!("{}+7 771 000 99 98", " ".repeat(MAX_CONTACT_INPUT_BYTES));
    assert_eq!(Phone::parse(&padded_phone, kz), Err(ContactError::TooLong));

    // 2) Control characters, CR/LF, NEL, U+2028/U+2029, and bidi overrides MUST NOT be stripped
    //    at leading/trailing edges or accepted inside emails and phones.
    for &(ch, label) in DANGEROUS_CHARS {
        let email_variants = [
            format!("{ch}ivan@example.org"),
            format!("ivan{ch}@example.org"),
            format!("ivan@exam{ch}ple.org"),
            format!("ivan@example.org{ch}"),
        ];
        for raw in email_variants {
            assert!(
                Email::parse(&raw).is_err(),
                "Email::parse must reject {label} in {raw:?}"
            );
        }

        let phone_variants = [
            format!("{ch}+7 771 000 99 98"),
            format!("+7 771{ch}000 99 98"),
            format!("+7 771 000 99 98{ch}"),
        ];
        for raw in phone_variants {
            assert!(
                Phone::parse(&raw, kz).is_err(),
                "Phone::parse must reject {label} in {raw:?}"
            );
        }
    }
}

#[test]
fn contacts_canonicalize_unicode_case_and_phone_prefixes_without_collisions_or_panics() {
    let kz = country("KZ");
    let de = country("DE");

    // Mixed-case email & ASCII spaces collapse to one unique key.
    assert_eq!(
        Email::parse("  AlIcE.Smith+Tag@ExAmPlE.ORG  ").unwrap(),
        Email::parse("alice.smith+tag@example.org").unwrap()
    );

    // Turkish dotted İ (U+0130) and dotless ı (U+0131): rejected in local part, deterministic in domain.
    assert_eq!(
        Email::parse("İvan@example.org"),
        Err(ContactError::EmailNameNotLatin)
    );
    assert_eq!(
        Email::parse("ışık@example.org"),
        Err(ContactError::EmailNameNotLatin)
    );
    let tr_nfc = Email::parse("ivan@İstanbul.example").unwrap();
    let tr_nfd = Email::parse("ivan@i\u{0307}stanbul.example").unwrap();
    let tr_ascii = Email::parse("ivan@istanbul.example").unwrap();
    assert_eq!(
        tr_nfc, tr_nfd,
        "NFC and NFD Turkish dotted I domain must match"
    );
    assert_ne!(
        tr_nfc, tr_ascii,
        "IDNA2008 keeps dotted-I domain distinct from ASCII i"
    );

    // German sharp s (ß / ẞ): rejected in local part; ß and ẞ map to the same punycode domain,
    // distinct from ASCII ss per DNS IDNA2008.
    assert_eq!(
        Email::parse("straße@example.org"),
        Err(ContactError::EmailNameNotLatin)
    );
    let sharp_lower = Email::parse("ivan@straße.test").unwrap();
    let sharp_upper = Email::parse("ivan@STRAẞE.test").unwrap();
    let ascii_ss = Email::parse("ivan@STRASSE.test").unwrap();
    assert_eq!(sharp_lower, sharp_upper);
    assert_eq!(sharp_lower.key(), "ivan@xn--strae-oqa.test");
    assert_ne!(sharp_lower, ascii_ss);

    // NFC vs NFD in IDN domains collapse to identical lookup keys.
    assert_eq!(
        Email::parse("ivan@caf\u{00e9}.test").unwrap(),
        Email::parse("ivan@cafe\u{0301}.test").unwrap()
    );

    // KZ mobile example from rlibphonenumber 2.2.21 (see contact_examples.tsv).
    let canonical = Phone::parse("+77710009998", kz).unwrap();
    for equivalent in [
        " +7 771 000 99 98 ",
        "8 (771) 000-99-98",
        "77710009998",
        "tel:+7-771-000-99-98",
        "810 7 771 000 99 98",
    ] {
        assert_eq!(
            Phone::parse(equivalent, kz).unwrap(),
            canonical,
            "{equivalent}"
        );
    }
    assert_eq!(Phone::parse("00 7 771 000 99 98", de).unwrap(), canonical);
    assert_eq!(
        Phone::parse("00 7 771 000 99 98", kz),
        Err(ContactError::PhoneWrongLength)
    );
    for malformed in [
        "++77710009998",
        "+0077710009998",
        "+077710009998",
        "00077710009998",
        "tel:++77710009998",
    ] {
        assert!(
            Phone::parse(malformed, kz).is_err(),
            "malformed phone must be rejected: {malformed}"
        );
    }

    // Contact::parse routes cleanly and never panics on multibyte prefix boundaries.
    for edge in ["\u{044f}", "é@", "@é", "tel:", "tél:+77710009998"] {
        let _ = Contact::parse(edge, kz);
    }
}

#[test]
fn people_places_orgs_agents_roles_and_reasons_reject_control_bidi_and_length_dos() {
    let org_id = Uuid::now_v7();
    let place_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let member_id = Uuid::now_v7();

    // Legitimate Kazakh, Cyrillic, Latin, and Persian ZWNJ names stay accepted.
    assert_eq!(
        validate_display_name(crate::test_text::get("padded_full_name")).unwrap(),
        crate::test_text::get("trimmed_full_name")
    );
    assert_eq!(
        validate_display_name("نم\u{200c}ونه").unwrap(),
        "نم\u{200c}ونه"
    );
    assert_eq!(validate_locale("kk-KZ").unwrap().as_str(), "kk-kz");
    assert!(
        NewName::new(crate::test_text::get("display_name"), true)
            .unwrap()
            .validate()
            .is_ok()
    );
    assert!(
        NewOrganization {
            tenant_id: org_id,
            kind: "library".to_owned(),
            name: crate::test_text::get("service_name").to_owned(),
            allow_self_signup: false,
        }
        .validate()
        .is_ok()
    );
    assert!(
        PlaceSpec {
            id: place_id,
            parent_id: org_id,
            kind: "branch".to_owned(),
            name: crate::test_text::get("place_name").to_owned(),
        }
        .validate()
        .is_ok()
    );
    assert!(
        NewAgent {
            id: agent_id,
            name: "Catalog Assistant".to_owned(),
        }
        .validate()
        .is_ok()
    );
    assert_eq!(
        validate_role_name("  Coordinator  ").unwrap(),
        "Coordinator"
    );
    assert_eq!(
        validate_personal_reason("  temporary cover for vacation  ").unwrap(),
        "temporary cover for vacation"
    );
    assert_eq!(validate_personal_reason("").unwrap(), "");

    // All 19 dangerous character classes rejected at leading, interior, and trailing positions.
    for &(ch, label) in DANGEROUS_CHARS {
        for bad in [
            format!("{ch}Label"),
            format!("Lab{ch}el"),
            format!("Label{ch}"),
        ] {
            assert!(
                validate_display_name(&bad).is_err(),
                "display_name must reject {label} in {bad:?}"
            );
            assert!(
                NewName::new(bad.clone(), true).is_err(),
                "NewName::new must reject {label}"
            );
            assert!(
                NewPerson {
                    display_name: Some(NewName {
                        text: bad.clone(),
                        confirmed: true,
                    }),
                    ..NewPerson::default()
                }
                .validate()
                .is_err(),
                "NewPerson::validate must reject {label} in display_name"
            );
            assert!(
                validate_locale(&format!("en{ch}")).is_err(),
                "locale must reject {label}"
            );
            assert!(
                NewOrganization {
                    tenant_id: org_id,
                    kind: "library".to_owned(),
                    name: bad.clone(),
                    allow_self_signup: false,
                }
                .validate()
                .is_err(),
                "NewOrganization name must reject {label}"
            );
            assert!(
                NewOrganization {
                    tenant_id: org_id,
                    kind: bad.clone(),
                    name: "Northwind".to_owned(),
                    allow_self_signup: false,
                }
                .validate()
                .is_err(),
                "NewOrganization kind must reject {label}"
            );
            assert!(
                PlaceSpec {
                    id: place_id,
                    parent_id: org_id,
                    kind: "branch".to_owned(),
                    name: bad.clone(),
                }
                .validate()
                .is_err(),
                "PlaceSpec name must reject {label}"
            );
            assert!(
                PlaceSpec {
                    id: place_id,
                    parent_id: org_id,
                    kind: bad.clone(),
                    name: "Main".to_owned(),
                }
                .validate()
                .is_err(),
                "PlaceSpec kind must reject {label}"
            );
            assert!(
                NewAgent {
                    id: agent_id,
                    name: bad.clone(),
                }
                .validate()
                .is_err(),
                "NewAgent name must reject {label}"
            );
            assert!(
                validate_role_name(&bad).is_err(),
                "role name must reject {label}"
            );
            assert!(
                NewPersonal {
                    membership_id: member_id,
                    permission: "cases.view".to_owned(),
                    effect: PersonalEffect::Add,
                    place_id,
                    expires_at: None,
                    reason: Some(bad.clone()),
                }
                .validate_reason()
                .is_err(),
                "NewPersonal reason must reject {label}"
            );
        }
    }

    // Excess length & megabyte whitespace-padding DoS rejected cleanly (without echoing input).
    assert!(
        validate_display_name(
            &crate::test_text::get("wide_character").repeat(MAX_DISPLAY_NAME_CHARS + 1)
        )
        .is_err()
    );
    assert!(validate_display_name(&format!("{}Ok", " ".repeat(2048))).is_err());
    assert!(
        NewOrganization {
            tenant_id: org_id,
            kind: "k".repeat(MAX_PLACE_KIND_CHARS + 1),
            name: "Org".to_owned(),
            allow_self_signup: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        PlaceSpec {
            id: place_id,
            parent_id: org_id,
            kind: "branch".to_owned(),
            name: "n".repeat(MAX_PLACE_NAME_CHARS + 1),
        }
        .validate()
        .is_err()
    );
    assert!(
        NewAgent {
            id: agent_id,
            name: "a".repeat(MAX_AGENT_NAME_CHARS + 1),
        }
        .validate()
        .is_err()
    );
    assert!(validate_role_name(&"r".repeat(MAX_ROLE_NAME_CHARS + 1)).is_err());
    assert!(validate_personal_reason(&"x".repeat(MAX_REASON_CHARS + 1)).is_err());
    assert!(check_single_line("   ", "field", 10).is_err());
    assert!(check_optional_single_line(&" ".repeat(10_000), "field", 10).is_err());

    let secret_name = "TopSecret\0Name";
    let err = validate_display_name(secret_name).unwrap_err();
    assert!(!err.to_string().contains("TopSecret"));
}

#[test]
fn action_code_audit_code_and_subjects_reject_dangerous_chars_and_excess_length() {
    let place_id = Uuid::now_v7();
    let path = PlacePath::of_root(place_id);

    for &(ch, label) in DANGEROUS_CHARS {
        let bad_action = format!("cases.open{ch}ed");
        assert_eq!(
            ActionCode::parse(&bad_action),
            Err(AuditError::NotAnAction),
            "ActionCode::parse must reject {label}"
        );
        assert_eq!(
            ActionCode::of_project(&bad_action),
            Err(AuditError::NotAnAction),
            "ActionCode::of_project must reject {label}"
        );

        let bad_code = format!("reason_{ch}x");
        assert_eq!(
            AuditCode::try_from(bad_code.as_str()),
            Err(AuditError::NotACode),
            "AuditCode must reject {label}"
        );

        let bad_kind = format!("case{ch}x");
        let bad_id = format!("id-{ch}1");
        assert_eq!(
            AuditSubject::new(&bad_kind, "123"),
            Err(AuditError::BadSubject),
            "AuditSubject kind must reject {label}"
        );
        assert_eq!(
            AuditSubject::new("case", &bad_id),
            Err(AuditError::BadSubject),
            "AuditSubject id must reject {label}"
        );
        assert_eq!(
            SubjectKey::new(&path, bad_kind.clone(), "123".to_owned()),
            Err(KeyError::BadKind),
            "SubjectKey kind must reject {label}"
        );
        assert_eq!(
            SubjectKey::new(&path, "case".to_owned(), bad_id.clone()),
            Err(KeyError::BadId),
            "SubjectKey id must reject {label}"
        );
        assert_eq!(
            WorkSubject {
                place_id,
                kind: bad_kind.clone(),
                id: "123".to_owned(),
            }
            .validate(),
            Err(KeyError::BadKind),
            "WorkSubject kind must reject {label}"
        );
        assert_eq!(
            WorkSubject {
                place_id,
                kind: "case".to_owned(),
                id: bad_id.clone(),
            }
            .validate(),
            Err(KeyError::BadId),
            "WorkSubject id must reject {label}"
        );
        assert_eq!(
            SubjectName {
                place: place_id,
                kind: bad_kind,
                id: "123".to_owned(),
            }
            .validate(),
            Err(KeyError::BadKind),
            "SubjectName kind must reject {label}"
        );
    }

    assert_eq!(
        ActionCode::parse(&format!("a.{}", "b".repeat(100))),
        Err(AuditError::NotAnAction)
    );
    assert_eq!(
        SubjectKey::new(&path, "k".repeat(65), "1".to_owned()),
        Err(KeyError::BadKind)
    );
    assert_eq!(
        SubjectKey::new(&path, "case".to_owned(), "x".repeat(129)),
        Err(KeyError::BadId)
    );
}

#[test]
fn permission_catalog_caps_code_length() {
    let over = format!("app.{}", "x".repeat(100));
    let spec = PermissionSpec {
        code: over.clone(),
        scope: Scope::Place,
        implies: vec![],
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person],
    };
    assert!(matches!(
        PermissionCatalog::new(vec![spec]),
        Err(CatalogError::BadCode { code }) if code == over
    ));
}

#[test]
fn totp_labels_reject_control_bidi_and_oversized_inputs() {
    let valid_engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha1).unwrap());
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);

    for &(ch, label) in DANGEROUS_CHARS {
        let bad_issuer = format!("Issuer{ch}Name");
        assert!(
            TotpConfig::new(bad_issuer, TotpAlgorithm::Sha1).is_err(),
            "TotpConfig::new must reject {label}"
        );
        let bad_account = format!("user{ch}@example.org");
        assert!(
            valid_engine.generate_enrollment(&bad_account).is_err(),
            "TotpEngine::generate_enrollment must reject {label}"
        );
        assert!(
            valid_engine
                .provisioning_uri(&bad_account, &secret)
                .is_err(),
            "TotpEngine::provisioning_uri must reject {label}"
        );
    }

    assert!(TotpConfig::new("a".repeat(200), TotpAlgorithm::Sha1).is_err());
    assert!(valid_engine.generate_enrollment(&"a".repeat(300)).is_err());

    // Oversized recovery code candidate fails fast without matching.
    let (_, mut set) = RecoveryCodeSet::generate(2).unwrap();
    let huge = "A".repeat(1024 * 64);
    assert!(matches!(
        set.consume(&huge),
        Err(AuthError::InvalidRecoveryCode)
    ));
}

#[test]
fn suggested_name_strips_bidi_and_caps_huge_inputs() {
    let payload = serde_json::json!({
        "name": {
            "firstName": "Label\u{202e}\u{2028}\u{2029}\u{0085}\0\r\nEnd",
            "lastName": crate::test_text::get("wide_character").repeat(50_000)
        }
    })
    .to_string();
    let name = SuggestedName::from_apple_user_field(&payload).unwrap();
    assert_eq!(name.given_name.as_deref(), Some("LabelEnd"));
    assert_eq!(name.family_name.as_deref().unwrap().chars().count(), 100);
}
