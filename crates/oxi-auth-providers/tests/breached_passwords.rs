//! New passwords against the real gate: own short list plus a file of breached passwords.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use oxi_auth_core::password::{
    Argon2Policy, PasswordEnrollmentContext, PasswordGate, PasswordHasher, normalize_password_nfc,
};
use oxi_auth_core::ports::{BreachChecker, BreachListKind, BreachLookup, DynBreachChecker};
use oxi_auth_core::weak_password::{SimplePasswordReason, WeakPasswordList};
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::BreachedPasswordFile;
use oxi_auth_providers::breached::{
    BreachFileError, FORMAT_VERSION, ListSource, TOTAL_RANGES, password_key,
    write_breached_password_file,
};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

const TEST_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/breached-test.bin");
const TEST_LIST: &str = include_str!("../testdata/breached-test.txt");
const PHRASE_WORDS: &str = include_str!("data/phrase_words.txt");

const NO_MFA: PasswordEnrollmentContext<'static> = PasswordEnrollmentContext {
    mfa_enforced: false,
    contextual_terms: Vec::new(),
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("breached-{}", Uuid::now_v7().simple()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gate_from(file: BreachedPasswordFile) -> PasswordGate {
    PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(file)),
        WeakPasswordList::builtin().with_project_words(["Northwind", "oxi-auth"]),
    )
}

fn gate() -> PasswordGate {
    gate_from(BreachedPasswordFile::open(Path::new(TEST_FILE)).unwrap())
}

fn source(kind: BreachListKind, ranges: u32) -> ListSource {
    ListSource {
        kind,
        source: "invented hashes".to_owned(),
        collected_at: "2026-12-22T00:00:00Z".parse::<DateTime<Utc>>().unwrap(),
        threshold: 100,
        ranges,
    }
}

fn invented_keys(count: usize, seed: u64) -> Vec<u64> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..count).map(|_| rng.r#gen()).collect()
}

async fn simple_reason(gate: &PasswordGate, password: &str) -> Option<SimplePasswordReason> {
    match gate.admit(&SecretString::new(password), &NO_MFA).await {
        Err(AuthError::PasswordTooSimple(reason)) => Some(reason),
        _ => None,
    }
}

#[tokio::test]
async fn guessable_passwords_are_refused_with_the_reason() {
    let gate = gate();
    for (case, (password, reason)) in [
        (
            crate::test_text::get("layout_sequence"),
            SimplePasswordReason::KeyboardRow,
        ),
        (
            crate::test_text::get("keyboard_run"),
            SimplePasswordReason::KeyboardRow,
        ),
        (
            crate::test_text::get("common_word"),
            SimplePasswordReason::CommonWord,
        ),
        (
            crate::test_text::get("common_word_suffix"),
            SimplePasswordReason::CommonWord,
        ),
        (
            crate::test_text::get("keyboard_row"),
            SimplePasswordReason::KeyboardRow,
        ),
        ("qwertyuiopasdfgh", SimplePasswordReason::KeyboardRow),
        ("1q2w3e4r5t6y7u8i", SimplePasswordReason::KeyboardRow),
        ("111111111111112", SimplePasswordReason::Repetition),
        (
            crate::test_text::get("repetition"),
            SimplePasswordReason::Repetition,
        ),
        ("h7Kqh7Kqh7Kqh7Kq", SimplePasswordReason::Repetition),
        (
            crate::test_text::get("sequence"),
            SimplePasswordReason::Sequence,
        ),
        (
            "Northwind2026Northwind2026",
            SimplePasswordReason::AccountOrService,
        ),
        (
            "northwind-northwind-2026",
            SimplePasswordReason::AccountOrService,
        ),
        // The same keys with the other layout switched on.
        ("gfhjkmgfhjkm2026", SimplePasswordReason::CommonWord),
        (
            crate::test_text::get("keyboard_run_alt"),
            SimplePasswordReason::KeyboardRow,
        ),
        // Kazakh words, and the Kazakh letters of the digit row.
        (
            crate::test_text::get("common_word_alt"),
            SimplePasswordReason::CommonWord,
        ),
        (
            crate::test_text::get("common_word_alt_suffix"),
            SimplePasswordReason::CommonWord,
        ),
        (
            crate::test_text::get("common_word_variant"),
            SimplePasswordReason::CommonWord,
        ),
        (
            crate::test_text::get("keyboard_row_alt"),
            SimplePasswordReason::KeyboardRow,
        ),
        (
            crate::test_text::get("keyboard_column"),
            SimplePasswordReason::KeyboardRow,
        ),
        // The Kazakh word for book typed in the Latin layout. Cyrillic i uses the digit 3 key.
        ("r3nfgr3nfg2026-2027", SimplePasswordReason::CommonWord),
        ("password123456789", SimplePasswordReason::KeyboardRow),
        ("123456789012345", SimplePasswordReason::KeyboardRow),
        ("letmein12345678", SimplePasswordReason::KeyboardRow),
        ("admin1234567890", SimplePasswordReason::KeyboardRow),
        ("changeme1234567", SimplePasswordReason::CommonWord),
        ("welcome12345678", SimplePasswordReason::KeyboardRow),
        (
            "correcthorsebatterystaple",
            SimplePasswordReason::CommonWord,
        ),
        ("aaaaaaaaaaaaaaaa", SimplePasswordReason::Repetition),
        ("                ", SimplePasswordReason::Repetition),
        ("973586429735864", SimplePasswordReason::Digits),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            password.chars().count() >= oxi_auth_core::password::NIST_MIN_SINGLE_FACTOR_CHARS,
            "case {case} must reach the simplicity check"
        );
        assert_eq!(
            simple_reason(&gate, password).await,
            Some(reason),
            "case {case}"
        );
    }
}

#[tokio::test]
async fn account_and_project_names_are_refused() {
    let gate = gate();
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec!["fixture.bot@accounts.test", "northwind-club", "oxi-auth"],
    };
    for password in [
        "Fixture-fixture-909",
        "my northwind club door",
        "NORTHWIND-CLUB-door-7",
        "demo-oxi-auth-test-only",
    ] {
        assert!(
            matches!(
                gate.admit(&SecretString::new(password), &ctx).await,
                Err(AuthError::PasswordTooSimple(
                    SimplePasswordReason::AccountOrService
                ))
            ),
            "{password}"
        );
    }
}

#[tokio::test]
async fn ordinary_phrases_and_long_passwords_are_admitted_and_hashed() {
    let gate = gate();
    let hasher = PasswordHasher::new(Argon2Policy::owasp_default());
    let long = "alpha-bravo-charlie-delta-echo-foxtrot-golf-hotel-india-juliet-kilo-1234";
    assert!(long.chars().count() >= 64);
    for password in [
        crate::test_text::get("ordinary_phrase"),
        crate::test_text::get("second_ordinary_phrase"),
        crate::test_text::get("third_ordinary_phrase"),
        "copper lantern quiet river",
        "h7Kq!x9Lw2#pVz4",
        "caf\u{e9}-secure-passphrase-2026",
        long,
    ] {
        let secret = SecretString::new(password);
        let admitted = gate.admit(&secret, &NO_MFA).await.unwrap();
        let phc = hasher.hash_new_password(&admitted).unwrap();
        hasher.verify_password(&secret, &phc).unwrap();
    }

    // Eight characters are enough only next to a second factor.
    assert!(matches!(
        gate.admit(&SecretString::new("fourteen-chars"), &NO_MFA)
            .await,
        Err(AuthError::PasswordPolicyViolation(_))
    ));
    let short = SecretString::new("eight-ch!");
    let with_mfa = PasswordEnrollmentContext {
        mfa_enforced: true,
        contextual_terms: vec!["alice@example.test"],
    };
    gate.admit(&short, &with_mfa).await.unwrap();
    assert!(matches!(
        gate.admit(&short, &NO_MFA).await,
        Err(AuthError::PasswordPolicyViolation(_))
    ));
}

#[tokio::test]
async fn one_unicode_form_for_the_list_and_the_hash() {
    let gate = gate();
    // Cyrillic short i as a single code point and as Cyrillic i followed by a combining breve.
    let composed = crate::test_text::get("composed_phrase");
    let decomposed = composed.replace('\u{0439}', crate::test_text::get("decomposed_letter"));
    assert_ne!(composed, decomposed);

    let dir = TempDir::new();
    let path = dir.file("list.bin");
    let key = password_key(&normalize_password_nfc(&SecretString::new(composed)).unwrap());
    write_breached_password_file(
        &path,
        &source(BreachListKind::Production, TOTAL_RANGES),
        vec![key],
    )
    .unwrap();
    let strict = gate_from(BreachedPasswordFile::open(&path).unwrap());
    let hasher = PasswordHasher::default();
    for typed in [composed, decomposed.as_str()] {
        assert!(matches!(
            strict.admit(&SecretString::new(typed), &NO_MFA).await,
            Err(AuthError::PasswordBreached)
        ));
    }
    // Case and spaces stay a part of the password, for the list and for the hash alike.
    for other in [
        crate::test_text::get("long_phrase"),
        crate::test_text::get("second_long_phrase"),
    ] {
        let admitted = strict
            .admit(&SecretString::new(other), &NO_MFA)
            .await
            .unwrap();
        let phc = hasher.hash_new_password(&admitted).unwrap();
        assert!(
            hasher
                .verify_password(&SecretString::new(composed), &phc)
                .is_err()
        );
    }

    let admitted = gate
        .admit(&SecretString::new(composed), &NO_MFA)
        .await
        .unwrap();
    let phc = hasher.hash_new_password(&admitted).unwrap();
    hasher
        .verify_password(&SecretString::new(decomposed.as_str()), &phc)
        .unwrap();
}

#[tokio::test]
async fn breached_simple_and_unchecked_passwords_are_different_answers() {
    let gate = gate();
    for leaked in TEST_LIST.lines() {
        assert!(
            matches!(
                gate.admit(&SecretString::new(leaked), &NO_MFA).await,
                Err(AuthError::PasswordBreached)
            ),
            "{leaked}"
        );
    }

    /// A project's own checker whose backend is down.
    struct Unreachable;
    impl BreachChecker for Unreachable {
        async fn lookup(&self, _password: &SecretString) -> Result<BreachLookup, AuthError> {
            Err(AuthError::StoreUnavailable("connection refused".to_owned()))
        }
        fn list_kind(&self) -> BreachListKind {
            BreachListKind::Production
        }
    }
    let broken = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(Unreachable)),
        WeakPasswordList::builtin(),
    );
    let err = broken
        .admit(&SecretString::new("copper lantern quiet river"), &NO_MFA)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::PasswordCheckUnavailable(_)));
    assert_eq!(err.code(), "password_check_unavailable");
}

#[tokio::test]
async fn a_project_sets_its_own_smallest_length_but_not_below_8() {
    let with_mfa = PasswordEnrollmentContext {
        mfa_enforced: true,
        contextual_terms: Vec::new(),
    };
    let admits = |gate: PasswordGate, ctx: PasswordEnrollmentContext<'static>, typed: &str| {
        let typed = SecretString::new(typed);
        async move { gate.admit(&typed, &ctx).await.is_ok() }
    };
    // 8, 9, 14, and 15 characters. The length is counted in characters, not in bytes.
    let words = [
        crate::test_text::get("project_term"),
        crate::test_text::get("project_term_variant"),
        "copper lantern",
        "copper lantern!",
    ];
    for (min, single, second) in [
        (None, [false, false, false, true], [true; 4]),
        (Some(8), [true; 4], [true; 4]),
        (
            Some(9),
            [false, true, true, true],
            [false, true, true, true],
        ),
        (
            Some(15),
            [false, false, false, true],
            [false, false, false, true],
        ),
    ] {
        let gate = || match min {
            None => gate(),
            Some(min) => gate().with_min_chars(min).unwrap(),
        };
        for ((typed, single), second) in words.into_iter().zip(single).zip(second) {
            assert_eq!(
                admits(gate(), NO_MFA, typed).await,
                single,
                "{min:?} {typed}"
            );
            assert_eq!(
                admits(gate(), with_mfa.clone(), typed).await,
                second,
                "{min:?} {typed}"
            );
        }
    }
    for refused in [0, 7, 65, usize::MAX] {
        assert!(matches!(
            gate().with_min_chars(refused),
            Err(AuthError::InvalidConfig(_))
        ));
    }
    assert!(gate().with_min_chars(64).is_ok());
}

#[tokio::test]
async fn a_refusal_never_repeats_the_password_or_the_account() {
    let gate = gate();
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec!["fixture.bot@accounts.test"],
    };
    for password in [
        crate::test_text::get("layout_sequence"),
        "Northwind2026Northwind2026",
        "fixture.bot@accounts.test-7",
        "every good boy deserves fudge",
        "short",
    ] {
        let err = gate
            .admit(&SecretString::new(password), &ctx)
            .await
            .unwrap_err();
        for text in [err.to_string(), format!("{err:?}"), err.code().to_owned()] {
            let text = text.to_lowercase();
            for secret in [
                crate::test_text::get("long_input"),
                "123",
                "northwind",
                "fixture",
                "accounts",
                "2026",
                "good boy",
                "short",
            ] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }
    assert!(!format!("{gate:?}").to_lowercase().contains("northwind"));
}

#[tokio::test]
async fn passwords_of_a_password_manager_are_not_refused_by_mistake() {
    let gate = gate();
    let mut rng = StdRng::seed_from_u64(62);
    let alphabet: Vec<char> = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .chain("!@#$%^&*-_=+".chars())
        .collect();
    for _ in 0..10_000 {
        let password: String = (0..16)
            .map(|_| *alphabet.choose(&mut rng).unwrap())
            .collect();
        assert_eq!(simple_reason(&gate, &password).await, None, "{password}");
    }
}

#[tokio::test]
async fn russian_phrases_are_not_refused_by_mistake() {
    assert_phrases_admitted("ru").await;
}

#[tokio::test]
async fn kazakh_phrases_are_not_refused_by_mistake() {
    assert_phrases_admitted("kk").await;
}

#[tokio::test]
async fn english_phrases_are_not_refused_by_mistake() {
    assert_phrases_admitted("en").await;
}

/// Four different random words of one language; at most one phrase in a thousand may be refused.
async fn assert_phrases_admitted(language: &str) {
    let gate = gate();
    let mut rng = StdRng::seed_from_u64(62);
    let words: Vec<&str> = PHRASE_WORDS
        .split_once(&format!("[{language}]"))
        .unwrap()
        .1
        .split('[')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let mut refused = Vec::new();
    let mut checked = 0;
    while checked < 10_000 {
        let phrase = words
            .choose_multiple(&mut rng, 4)
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        if phrase.chars().count() < 15 {
            continue;
        }
        checked += 1;
        if simple_reason(&gate, &phrase).await.is_some() {
            refused.push(phrase);
        }
    }
    assert!(
        refused.len() <= 10,
        "{} of {checked}: {refused:?}",
        refused.len()
    );
}

#[test]
fn every_listed_key_is_found_and_false_alarms_are_rare() {
    let dir = TempDir::new();
    let path = dir.file("million.bin");
    let keys = invented_keys(1_000_000, 1);
    write_breached_password_file(
        &path,
        &source(BreachListKind::Production, TOTAL_RANGES),
        keys.clone(),
    )
    .unwrap();
    let file = BreachedPasswordFile::open(&path).unwrap();
    assert_eq!(file.info().entries, 1_000_000);
    assert_eq!(file.info().threshold, 100);
    assert_eq!(
        keys.iter().filter(|key| !file.contains_key(**key)).count(),
        0
    );

    let probes = invented_keys(2_000_000, 2);
    let alarms = probes.iter().filter(|key| file.contains_key(**key)).count();
    // One in 50 000 is allowed, the filter gives about one in 65 000.
    assert!(alarms <= 40, "{alarms} false alarms in 2 000 000");
}

#[test]
fn damaged_files_are_refused_with_the_reason() {
    let dir = TempDir::new();
    let path = dir.file("list.bin");
    write_breached_password_file(
        &path,
        &source(BreachListKind::Production, TOTAL_RANGES),
        invented_keys(500, 3),
    )
    .unwrap();
    let good = fs::read(&path).unwrap();
    BreachedPasswordFile::open(&path).unwrap();
    let refusal = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        BreachedPasswordFile::open(&path).unwrap_err()
    };

    assert!(matches!(
        refusal(&good[..good.len() - 1]),
        BreachFileError::WrongLength { expected, actual } if expected == actual + 1
    ));
    let mut longer = good.clone();
    longer.push(0);
    assert!(matches!(
        refusal(&longer),
        BreachFileError::WrongLength { .. }
    ));
    assert!(matches!(
        refusal(&good[..20]),
        BreachFileError::WrongLength { .. }
    ));
    assert!(matches!(refusal(b""), BreachFileError::Empty));
    assert!(matches!(
        refusal("password\nqwerty\n".repeat(100).as_bytes()),
        BreachFileError::WrongSignature
    ));

    let mut newer = good.clone();
    newer[8..12].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
    let err = refusal(&newer);
    assert!(matches!(
        err,
        BreachFileError::UnsupportedVersion { found: 2 }
    ));
    assert!(err.to_string().contains("version 2"), "{err}");

    // One changed bit in any byte is noticed, whatever the byte means.
    for index in 0..good.len() {
        let mut changed = good.clone();
        changed[index] ^= 1 << (index % 8);
        refusal(&changed);
    }
    let mut body = good.clone();
    body[good.len() - 40] ^= 1;
    assert!(matches!(refusal(&body), BreachFileError::WrongChecksum));

    fs::remove_file(&path).unwrap();
    let err = BreachedPasswordFile::open(&path).unwrap_err();
    assert!(matches!(err, BreachFileError::Missing));
    assert!(err.to_string().contains("does not exist"), "{err}");
}

#[test]
fn an_unfinished_collection_is_refused_and_an_empty_one_is_not_written() {
    let dir = TempDir::new();
    let path = dir.file("list.bin");
    write_breached_password_file(
        &path,
        &source(BreachListKind::Production, TOTAL_RANGES - 1),
        invented_keys(10, 4),
    )
    .unwrap();
    assert!(matches!(
        BreachedPasswordFile::open(&path).unwrap_err(),
        BreachFileError::Incomplete { collected } if collected == TOTAL_RANGES - 1
    ));
    assert!(matches!(
        write_breached_password_file(&path, &source(BreachListKind::Test, 0), Vec::new()),
        Err(BreachFileError::NoEntries)
    ));
}

/// The file in the repository is exactly what its readable list gives. To change it, edit
/// `testdata/breached-test.txt` and run `oxi-auth-server breach-file test-list`.
#[test]
fn the_repository_test_file_matches_its_list() {
    let dir = TempDir::new();
    let path = dir.file("rebuilt.bin");
    let keys = TEST_LIST
        .lines()
        .map(|line| password_key(&SecretString::new(line)))
        .collect();
    let source = ListSource {
        kind: BreachListKind::Test,
        source: "test list".to_owned(),
        collected_at: DateTime::UNIX_EPOCH,
        threshold: 1,
        ranges: 0,
    };
    write_breached_password_file(&path, &source, keys).unwrap();
    assert_eq!(fs::read(&path).unwrap(), fs::read(TEST_FILE).unwrap());
    let file = BreachedPasswordFile::open(Path::new(TEST_FILE)).unwrap();
    assert_eq!(file.info().kind, BreachListKind::Test);
}
