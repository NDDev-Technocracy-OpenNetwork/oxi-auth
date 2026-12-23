//! Hashes of older projects. All of them were made by the libraries the projects use (pwdlib,
//! argon2-cffi) from invented passwords.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use oxi_auth_core::SecretString;
use oxi_auth_core::imported_password::{COSTLIEST_IMPORTED, IMPORTED_PREFIX, mark_imported_hash};
use oxi_auth_core::password::{Argon2Policy, PasswordCheck, PasswordHasher};
use unicode_normalization::UnicodeNormalization;

const PLAIN: &str = "synthetic-old-pass";
const CYRILLIC: &str = include_str!("../../../tests/i18n/imported_phrase.txt");

const ARGON_64M: &str = "$argon2id$v=19$m=65536,t=3,p=4$hzpeG1ewfhotWhnfvkohJg$Mo200aFVMaeY0hOLNLOAT70nC9j6fIPLVFgNE/m7lh8";
const ARGON_64M_NFD: &str = "$argon2id$v=19$m=65536,t=3,p=4$5e95DupCuBWutVqyotdmgg$ZBo/hVKCJTWcXDci9lMZuAWWD/kwdpq/Xv4V7EWn7C0";
const ARGON_19M: &str = "$argon2id$v=19$m=19456,t=2,p=1$LWfeXXu26gQG/y2ZWsYNeg$+PXkRzltWAcIGoncixdl0zZsKlGQsc0byUh21eggsoY";
/// The parameters are ours, but the project did not bring the password to one Unicode form.
const ARGON_19M_NFD: &str = "$argon2id$v=19$m=19456,t=2,p=1$GNd+9L6ZQIKZ5lelt9sRWQ$zxpMJ0EiNJcpX67SwT2olWD5s+za1euoouQUtAkJd+0";
const ARGON_1M: &str = "$argon2id$v=19$m=1024,t=1,p=1$sb0/rHtCvuv6r19wLA+4iA$AsWeIeu//plMQj7gzxlh2vVaKZljhRk5St9nEXQ18Co";
/// Of the password `old8char`.
const ARGON_SHORT: &str = "$argon2id$v=19$m=1024,t=1,p=1$KDgS4bu9aBzpeYh5Stw9Pg$nxfl4b9iWmVZQdXLXDBTLT5kghesSur3/YuO/Cx/aio";
const ARGON2I: &str = "$argon2i$v=19$m=65536,t=3,p=4$e4U6FuhdQO/ZXrqTFSBvkQ$iHa8jzvG2qLmmklbDf91cBz7M1EW6TGh7xHJvUTpWQM";
/// No project has such hashes any more, and they are not accepted.
const BCRYPT: &str = "$2b$12$OqeR8ZRZm6P4mGBKXIM1XuZOgpS0nwfDCeXfI7XT.f4Vsuwcpb5K6";

fn check(typed: &str, stored: &str) -> PasswordCheck {
    PasswordHasher::default()
        .check_sign_in(&SecretString::new(typed), Some(stored))
        .unwrap()
}

fn imported(hash: &str) -> String {
    mark_imported_hash(hash).expect("the hash is accepted")
}

fn refused(typed: &str, stored: &str) -> bool {
    matches!(check(typed, stored), PasswordCheck::Refused)
}

/// Sign in with an imported hash and return the own one that replaces it.
fn replaced(typed: &str, hash: &str) -> String {
    match check(typed, &imported(hash)) {
        PasswordCheck::Accepted {
            replacement: Some(own),
        } => own,
        _ => panic!("the old password must work and be replaced: {hash}"),
    }
}

#[test]
fn every_kind_of_old_hash_signs_in_once_and_becomes_our_own() {
    for hash in [ARGON_64M, ARGON_19M, ARGON_1M] {
        let own = replaced(PLAIN, hash);
        assert!(own.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{own}");
        assert!(matches!(
            check(PLAIN, &own),
            PasswordCheck::Accepted { replacement: None }
        ));
        assert!(refused("synthetic-old-pasS", &imported(hash)));
        assert!(refused("synthetic-old-pasS", &own));
    }
    // Shorter than any new password may be.
    replaced("old8char", ARGON_SHORT);
}

#[test]
fn an_old_password_works_in_the_form_it_was_typed() {
    let decomposed: String = CYRILLIC.nfd().collect();
    assert_ne!(decomposed, CYRILLIC);
    for hash in [ARGON_64M_NFD, ARGON_19M_NFD] {
        let own = replaced(&decomposed, hash);
        // Our hash knows one form, so from now on both ways of typing work.
        for typed in [CYRILLIC, &decomposed] {
            assert!(!refused(typed, &own));
        }
        // Without the mark the hash counts as ours and gets the one form only.
        assert!(refused(&decomposed, hash));
    }
    // The other way round: set in the composed form, typed in the other one. Our own hash is what a
    // project would have made from the composed form.
    let composed = replaced(&decomposed, ARGON_64M_NFD);
    replaced(&decomposed, &composed);
}

#[test]
fn hashes_above_the_limits_and_texts_that_are_no_hashes_are_not_passwords() {
    let argon = |params: &str| ARGON_64M.replace("m=65536,t=3,p=4", params);
    let bad = [
        argon("m=65537,t=1,p=1"),
        argon("m=4194304,t=1,p=1"),
        argon("m=65536,t=4,p=1"),
        argon("m=1024,t=4294967295,p=1"),
        argon("m=65536,t=3,p=5"),
        ARGON2I.to_owned(),
        ARGON_64M.replace("$argon2id$", "$argon2d$"),
        ARGON_64M.replace("v=19", "v=16"),
        ARGON_64M.replace("$v=19", ""),
        // 12 bytes of digest instead of 16.
        "$argon2id$v=19$m=65536,t=3,p=4$hzpeG1ewfhotWhnfvkohJg$Mo200aFVMaeY0hOL".to_owned(),
        "$argon2id$v=19$m=65536,t=3,p=4$hzpeG1ewfhotWhnfvkohJg".to_owned(),
        format!("{ARGON_64M} "),
        format!("{ARGON_64M}\n"),
        BCRYPT.to_owned(),
        "!erased:4f2c1a".to_owned(),
        "!".to_owned(),
        "*".to_owned(),
        String::new(),
        PLAIN.to_owned(),
        crate::test_text::get("long_input").repeat(10),
        "$".repeat(100_000),
        "pbkdf2_sha256$600000$salt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
    ];
    for text in &bad {
        assert_eq!(mark_imported_hash(text), None, "{text}");
        // And if it got into the database anyway, the sign-in is closed without an error.
        for stored in [text.clone(), format!("{IMPORTED_PREFIX}{text}")] {
            for typed in [PLAIN, text] {
                assert!(refused(typed, &stored), "{stored}");
            }
        }
    }
    // These hashes need a secret or a text of the old project, and nobody has it here.
    for extra in ["keyid=AAAA", "data=AAAA"] {
        let hash = argon(&format!("m=65536,t=3,p=4,{extra}"));
        assert_eq!(mark_imported_hash(&hash), None, "{hash}");
        assert!(refused(PLAIN, &format!("{IMPORTED_PREFIX}{hash}")));
    }
    // A mark is not accepted twice.
    assert_eq!(mark_imported_hash(&imported(ARGON_64M)), None);
    assert!(matches!(
        PasswordHasher::default().check_sign_in(&SecretString::new(PLAIN), None),
        Ok(PasswordCheck::Refused)
    ));
    // Exactly at the limits.
    for params in ["m=65536,t=3,p=4", "m=19456,t=10,p=1", "m=8192,t=24,p=1"] {
        assert!(mark_imported_hash(&argon(params)).is_some(), "{params}");
    }
}

/// The time of every sign-in is measured with this one, so it must really be accepted.
#[test]
fn the_costliest_hash_is_accepted_and_opens_for_nobody() {
    let raw = COSTLIEST_IMPORTED.strip_prefix(IMPORTED_PREFIX).unwrap();
    assert_eq!(mark_imported_hash(raw).as_deref(), Some(COSTLIEST_IMPORTED));
    for typed in [PLAIN, "nobody has this password"] {
        assert!(refused(typed, COSTLIEST_IMPORTED));
    }
}

#[test]
fn a_password_that_cannot_be_typed_is_refused_like_a_wrong_one() {
    for stored in [ARGON_19M.to_owned(), imported(ARGON_64M)] {
        assert!(refused("", &stored));
        assert!(refused(&"a".repeat(1025), &stored));
    }
}

#[test]
fn a_replacement_uses_the_parameters_of_today() {
    let hasher = PasswordHasher::new(Argon2Policy::hardened());
    let answer = hasher
        .check_sign_in(&SecretString::new(PLAIN), Some(&imported(ARGON_19M)))
        .unwrap();
    let PasswordCheck::Accepted {
        replacement: Some(own),
        ..
    } = answer
    else {
        panic!("the old password must work");
    };
    assert!(own.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{own}");
}
