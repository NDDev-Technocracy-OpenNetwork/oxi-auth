//! Lookup keys of emails and phones: pinned examples, random input, storage and redaction.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use oxi_auth_core::contact::{
    Contact, ContactError, ContactKind, ContactView, DefaultCountry, Email,
    MAX_CONTACT_INPUT_BYTES, Phone,
};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

const EXAMPLES: &str = include_str!("contact_examples.tsv");

fn country(code: &str) -> DefaultCountry {
    code.parse().unwrap()
}

fn unescape(text: &str) -> String {
    let mut plain = String::new();
    let mut rest = text;
    while let Some((before, escape)) = rest.split_once('\\') {
        plain.push_str(before);
        let mut chars = escape.chars();
        plain.push(match chars.next().unwrap() {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '0' => '\0',
            'u' => {
                let (code, after) = chars.as_str()[1..].split_once('}').unwrap();
                chars = after.chars();
                char::from_u32(u32::from_str_radix(code, 16).unwrap()).unwrap()
            }
            other => panic!("unknown escape \\{other} in the example table"),
        });
        rest = chars.as_str();
    }
    plain + rest
}

fn reason(error: ContactError) -> String {
    let code = serde_json::to_value(error).unwrap();
    format!("!{}", code.as_str().unwrap())
}

/// A key read as input is the same key, and it survives the trip through storage.
fn assert_stable(contact: &Contact) {
    let key = contact.key();
    let again: Contact = match contact.kind() {
        ContactKind::Email => Email::parse(key).unwrap().into(),
        ContactKind::Phone => Phone::parse(key, country("US")).unwrap().into(),
        other => panic!("no stability check for {other:?}"),
    };
    assert_eq!(again.key(), key);

    let stored = Contact::from_stored(contact.kind(), contact.entered().into(), key.into());
    let stored = stored.unwrap();
    assert_eq!(&stored, contact);
    assert_eq!(stored.entered(), contact.entered());
    assert_eq!(stored.check_stored_key(), Ok(()));
}

#[test]
fn example_table_gives_the_pinned_keys() {
    let mut wrong = Vec::new();
    let (mut phones, mut emails) = (0, 0);
    for (index, line) in EXAMPLES.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').collect();
        let input = unescape(columns[2]);
        let contact: Result<Contact, _> = match columns[0] {
            "email" => {
                emails += 1;
                Email::parse(&input).map(Into::into)
            }
            "phone" => {
                phones += 1;
                Phone::parse(&input, country(columns[1])).map(Into::into)
            }
            other => panic!("unknown kind {other}"),
        };
        let got = match &contact {
            Ok(contact) => {
                assert_stable(contact);
                match contact.kind() {
                    ContactKind::Phone => format!("{}\t{}", contact.key(), contact.display()),
                    _ => {
                        assert_eq!(contact.display(), contact.key());
                        contact.key().to_owned()
                    }
                }
            }
            Err(error) => reason(*error),
        };
        let expected = columns[3..].join("\t");
        if got != expected {
            wrong.push(format!(
                "line {}: expected {expected}, got {got}",
                index + 1
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    assert!(
        phones >= 60 && emails >= 60,
        "{phones} phones, {emails} emails"
    );
}

/// 200 random numbers in each of the 700 area codes `+7 300` to `+7 999`.
#[test]
fn plus_seven_numbers_are_never_damaged() {
    let check = |areas: std::ops::Range<u64>| {
        let mut random = StdRng::seed_from_u64(areas.start);
        let (kz, ru) = (country("KZ"), country("RU"));
        let (mut total, mut accepted) = (0, 0);
        for area in areas {
            for _ in 0..200 {
                total += 1;
                let national = format!("{area}{:07}", random.gen_range(0..10_000_000));
                let number = format!("+7{national}");
                match Phone::parse(&number, kz) {
                    Ok(phone) => {
                        accepted += 1;
                        assert_eq!(phone.key(), number);
                        for typed in [
                            national.clone(),
                            format!("8{national}"),
                            format!("7{national}"),
                        ] {
                            for default in [kz, ru] {
                                let phone = Phone::parse(&typed, default);
                                assert_eq!(phone.as_ref().map(Phone::key), Ok(&*number), "{typed}");
                            }
                        }
                    }
                    Err(error) => {
                        assert_eq!(error, ContactError::PhoneNotAssigned, "{number}");
                        assert_eq!(Phone::parse(&number, ru), Err(error));
                    }
                }
            }
        }
        (total, accepted)
    };
    let counts: Vec<(u32, u32)> = std::thread::scope(|scope| {
        let parts: Vec<_> = (300..1000)
            .step_by(100)
            .map(|start| scope.spawn(move || check(start..start + 100)))
            .collect();
        parts.into_iter().map(|part| part.join().unwrap()).collect()
    });
    let total: u32 = counts.iter().map(|(total, _)| total).sum();
    let accepted: u32 = counts.iter().map(|(_, accepted)| accepted).sum();
    println!("{accepted} of {total} random +7 numbers exist in the numbering plan");
    assert_eq!(total, 140_000);
    assert!(accepted > 30_000, "only {accepted} numbers were accepted");
}

#[test]
fn normalizing_twice_changes_nothing_on_random_strings() {
    let email_parts: &[&str] = &[
        "a",
        "Z",
        "ivan",
        "0",
        "7",
        ".",
        "+",
        "-",
        "_",
        "'",
        "\"",
        " ",
        "@",
        crate::test_text::get("local_part_letter"),
        crate::test_text::get("domain_letter"),
        "ß",
        "ς",
        "Σ",
        "İ",
        "ı",
        "é",
        "e\u{301}",
        "\u{ad}",
        "\u{200b}",
        "\u{200d}",
        "。",
        "Ａ",
        "xn--",
        "李",
        "\u{645}",
        "ǆ",
        "K",
        "ﬁ",
        "🙂",
        "\n",
    ];
    const PHONE: &[&str] = &[
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "7", "8", "+", "00", "810", " ", "-",
        "(", ")", "\u{a0}", "\u{2011}", "７", "#", "x", ".", "~", "\u{202a}",
    ];
    let mut random = StdRng::seed_from_u64(53);
    let mut pick = |pieces: &[&str], most: usize| -> String {
        let count = random.gen_range(1..=most);
        (0..count)
            .map(|_| *pieces.choose(&mut random).unwrap())
            .collect()
    };
    let (mut emails, mut phones) = (0, 0);
    for _ in 0..40_000 {
        let name = pick(&email_parts[..10], 4);
        for address in [
            format!("{name}@{}.{}", pick(email_parts, 4), pick(email_parts, 2)),
            format!("{}@example.org", pick(email_parts, 4)),
        ] {
            if let Ok(email) = Email::parse(&address) {
                emails += 1;
                assert!(email.key().is_ascii());
                assert_stable(&email.into());
            }
        }
        for number in [pick(PHONE, 16), format!("+{}", pick(PHONE, 16))] {
            if let Ok(phone) = Phone::parse(&number, country("KZ")) {
                phones += 1;
                assert_stable(&phone.into());
            }
        }
    }
    println!("accepted {emails} random emails and {phones} random phones");
    assert!(
        emails > 5_000 && phones > 100,
        "{emails} emails, {phones} phones"
    );
}

#[test]
fn length_limits_hold() {
    let name = "a".repeat(64);
    let label = "b".repeat(63);
    // 64 + @ + 3 * 63 + 2 dots + ".org" is above 254, one label less is below.
    assert!(Email::parse(&format!("{name}@{label}.{label}.org")).is_ok());
    assert_eq!(
        Email::parse(&format!("{name}@{label}.{label}.{label}.org")),
        Err(ContactError::TooLong)
    );
    assert_eq!(
        Email::parse(&format!("a{name}@example.org")),
        Err(ContactError::EmailNameInvalid)
    );
    let huge = "7".repeat(MAX_CONTACT_INPUT_BYTES + 1);
    assert_eq!(Email::parse(&huge), Err(ContactError::TooLong));
    assert_eq!(
        Phone::parse(&huge, country("KZ")),
        Err(ContactError::TooLong)
    );
    assert_eq!(
        Phone::parse(&huge[1..], country("KZ")),
        Err(ContactError::PhoneTooLong)
    );
}

#[test]
fn default_country_must_exist() {
    for code in ["KZ", "RU", "kz", "US"] {
        assert!(code.parse::<DefaultCountry>().is_ok(), "{code}");
    }
    for code in [
        "",
        "K",
        "KAZ",
        "ZZ",
        "XX",
        "001",
        "+7",
        crate::test_text::get("country_code"),
    ] {
        assert_eq!(
            code.parse::<DefaultCountry>(),
            Err(ContactError::UnknownCountry),
            "{code}"
        );
    }
}

/// A number the workspace no longer knows still loads; only the database check reports it.
#[test]
fn stored_contacts_load_whatever_the_library_thinks() {
    let load = |kind, entered: &str, key: &str| {
        Contact::from_stored(kind, entered.to_owned(), key.to_owned())
    };
    let retired = load(ContactKind::Phone, "8 000 000 00 00", "+70000000000").unwrap();
    assert_eq!(retired.key(), "+70000000000");
    assert_eq!(retired.entered(), "8 000 000 00 00");
    assert_eq!(
        retired.check_stored_key(),
        Err(ContactError::PhoneNotAssigned)
    );

    let foreign = load(ContactKind::Phone, "+999 1", "+9991").unwrap();
    assert_eq!(foreign.display(), "+9991");

    let old_rule = load(ContactKind::Email, "ivan@straße.test", "ivan@strasse.test").unwrap();
    assert_eq!(old_rule.key(), "ivan@strasse.test");
    assert_eq!(
        old_rule.check_stored_key(),
        Err(ContactError::StoredKeyOutdated)
    );

    for (kind, key) in [
        (ContactKind::Phone, ""),
        (ContactKind::Phone, "+"),
        (ContactKind::Phone, "12025550100"),
        (ContactKind::Phone, "+7 701"),
        (ContactKind::Phone, "+7701abc"),
        (ContactKind::Phone, "ivan@example.org"),
        (ContactKind::Email, ""),
        (ContactKind::Email, "ivan"),
        (ContactKind::Email, "@example.org"),
        (ContactKind::Email, "ivan@"),
        (ContactKind::Email, "a@b@c.test"),
        (ContactKind::Email, crate::test_text::get("unicode_email")),
        (ContactKind::Email, "ivan@example.org\n"),
        (ContactKind::Email, "+12025550100"),
    ] {
        assert_eq!(
            load(kind, "x", key),
            Err(ContactError::StoredKeyMalformed),
            "{key:?}"
        );
    }
}

#[test]
fn same_key_is_the_same_contact() {
    let kz = country("KZ");
    // KZ mobile example from rlibphonenumber 2.2.21, as in contact_examples.tsv.
    assert_eq!(
        Phone::parse("8 771 000 99 98", kz),
        Phone::parse("+77710009998", kz)
    );
    assert_eq!(
        Email::parse(crate::test_text::get("unicode_email_variant")),
        Email::parse("ivan@xn--80a1acny.xn--p1ai.example")
    );
    assert_ne!(
        Email::parse(crate::test_text::get("unicode_local_part")),
        Email::parse("ivan@copa.test")
    );
}

#[test]
fn values_stay_out_of_debug_errors_and_hints() {
    let email: Contact = Email::parse("Secret.Name@Hidden.example").unwrap().into();
    let phone: Contact = Phone::parse("+1 202 555 0101", country("US"))
        .unwrap()
        .into();
    assert_eq!(format!("{email:?}"), "Email(Email([REDACTED]))");
    assert_eq!(format!("{phone:?}"), "Phone(Phone([REDACTED]))");
    let view = format!("{:?}", ContactView::from(&email));
    assert!(!view.to_lowercase().contains("secret") && !view.contains("idden"));

    assert_eq!(email.masked(), "s***@***.example");
    assert_eq!(phone.masked(), "+***01");

    let refused = Email::parse("secret name@example.org").unwrap_err();
    assert!(!format!("{refused} {refused:?}").contains("secret"));
}

#[test]
fn json_shows_the_contact_without_its_key() {
    let phone: Contact = Phone::parse("8 (771) 000-99-98", country("KZ"))
        .unwrap()
        .into();
    let email: Contact = Email::parse(crate::test_text::get("unicode_domain"))
        .unwrap()
        .into();
    let json = serde_json::to_value([ContactView::from(&phone), ContactView::from(&email)]);
    assert_eq!(
        json.unwrap(),
        serde_json::json!([
            {"kind": "phone", "entered": "8 (771) 000-99-98", "display": "+7 771 000 9998"},
            {"kind": "email", "entered": crate::test_text::get("unicode_domain"), "display": "ivan@xn--80a1acny.xn--p1ai.example"},
        ])
    );
    for kind in [ContactKind::Email, ContactKind::Phone] {
        assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
    }
}
