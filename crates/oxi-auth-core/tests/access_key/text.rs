use std::collections::BTreeSet;

use oxi_auth_core::access_key::{KEY_PATTERN, KeyTextError, PresentedKey, Purpose};

use super::world::{HOLDERS, issue, shown, stored};

/// Made in Python with `zlib.crc32`, as somebody who looks for leaked keys would do.
const FROM_ANOTHER_LANGUAGE: [(Purpose, &str); 3] = [
    (
        Purpose::Agent,
        "oxi_agent_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop03vQZIw",
    ),
    (
        Purpose::Service,
        "oxi_service_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop03xgCBL",
    ),
    (
        Purpose::Operator,
        "oxi_operator_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop027P4rf",
    ),
];

fn why(text: &str) -> KeyTextError {
    PresentedKey::parse(text).expect_err(text)
}

#[test]
fn text_of_a_key_is_the_same_in_every_language() {
    for (purpose, text) in FROM_ANOTHER_LANGUAGE {
        let key = PresentedKey::parse(text).unwrap();
        assert_eq!(key.purpose(), purpose);
        assert_eq!(key.code().as_str(), "0123456789abcdef");
    }
}

#[test]
fn new_key_is_read_back_and_fits_the_pattern_for_scanners() {
    // The pattern, taken apart: the repository has no engine for it.
    assert_eq!(
        KEY_PATTERN,
        r"\boxi_(agent|service|operator)_[0-9a-z]{16}_[0-9A-Za-z]{49}\b"
    );
    let mut seen = BTreeSet::new();
    for holder in HOLDERS {
        for _ in 0..200 {
            let issued = issue(holder);
            let text = issued.key.text.expose_secret();
            let parts: Vec<&str> = text.split('_').collect();
            assert_eq!(parts[..2], ["oxi", holder.purpose().as_str()]);
            assert_eq!((parts[2].len(), parts[3].len(), parts.len()), (16, 49, 4));
            let lower = |c: char| c.is_ascii_digit() || c.is_ascii_lowercase();
            assert!(parts[2].chars().all(lower));
            assert!(parts[3].chars().all(|c| c.is_ascii_alphanumeric()));
            assert_eq!(shown(&issued).code(), &issued.row.code);
            assert_eq!(issued.row.code.as_str(), parts[2]);
            assert!(text.starts_with(&issued.row.code.shown(holder.purpose())));
            assert!(seen.insert(text.to_owned()));
        }
    }
}

#[test]
fn one_wrong_character_anywhere_is_noticed_without_the_database() {
    let text = FROM_ANOTHER_LANGUAGE[0].1;
    for at in 0..text.len() {
        for other in ['0', 'a', 'Z', '_', ' ', '-'] {
            if text[at..].starts_with(other) {
                continue;
            }
            let mut wrong = text.to_owned();
            wrong.replace_range(at..=at, &other.to_string());
            let _ = why(&wrong);
        }
    }
    // Two neighbours swapped, the usual mistake of a hand.
    for at in 0..text.len() - 1 {
        let mut bytes = text.as_bytes().to_vec();
        bytes.swap(at, at + 1);
        let swapped = String::from_utf8(bytes).unwrap();
        if swapped != text {
            let _ = why(&swapped);
        }
    }
}

#[test]
fn key_for_one_thing_does_not_become_a_key_for_another() {
    let text = FROM_ANOTHER_LANGUAGE[0].1;
    let as_operator = text.replace("_agent_", "_operator_");
    assert_eq!(why(&as_operator), KeyTextError::Checksum);

    // Even with a right checksum: the digest covers the purpose.
    let agent = issue(HOLDERS[0]);
    let mut row = stored(&agent);
    row.row.holder = HOLDERS[2];
    let answer = oxi_auth_core::access_key::check_key(
        &shown(&agent),
        Some(&row),
        oxi_auth_core::access_key::Door::Operator,
        super::world::at(1),
    );
    assert!(answer.is_err());
}

#[test]
fn other_texts_are_not_keys() {
    for (text, reason) in [
        ("", KeyTextError::NotAKey),
        ("oxi_live_0123456789abcdef_secret", KeyTextError::NotAKey),
        ("oxi_agent", KeyTextError::NotAKey),
        ("OXI_AGENT_0123456789ABCDEF_", KeyTextError::NotAKey),
        ("oxi_agent_", KeyTextError::Malformed),
        ("oxi_agent_0123456789abcdef_", KeyTextError::Malformed),
        ("oxi_agent_0123456789ABCDEF_x", KeyTextError::Malformed),
        (crate::test_text::get("key_text"), KeyTextError::Malformed),
    ] {
        assert_eq!(why(text), reason, "{text}");
    }
    let good = FROM_ANOTHER_LANGUAGE[0].1;
    for wrong in [format!("{good}0"), format!(" {good}"), format!("{good}\n")] {
        let _ = why(&wrong);
    }
}

#[test]
fn secret_shows_up_nowhere_but_in_the_new_key() {
    for holder in HOLDERS {
        let issued = issue(holder);
        let text = issued.key.text.expose_secret();
        let secret = text.rsplit('_').next().unwrap();
        let digest = hex::encode(issued.key.digest.as_bytes());
        for told in [
            format!("{issued:?}"),
            format!("{:?}", shown(&issued)),
            format!("{:?}", stored(&issued)),
            serde_json::to_string(&issued.row).unwrap(),
            serde_json::to_string(&issued.event).unwrap(),
        ] {
            assert!(!told.contains(secret) && !told.contains(&digest), "{told}");
            assert!(told.contains(issued.row.code.as_str()), "{told}");
        }
        assert!(serde_json::to_string(&issued.key.digest).is_err());
    }
}
