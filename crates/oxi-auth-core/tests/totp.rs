//! TOTP codes, step window, single use, and the provisioning URI.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use chrono::{DateTime, Utc};
use oxi_auth_core::error::AuthError;
use oxi_auth_core::totp::{TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use totp_rs::{Algorithm, Totp};

const RFC_SHA1_KEY: &[u8] = b"12345678901234567890";
const RFC_SHA256_KEY: &[u8] = b"12345678901234567890123456789012";
/// Start of an arbitrary 30-second step.
const STEP: u64 = 60_000_000;
const STEP_START: i64 = 1_800_000_000;

fn at(unix_secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(unix_secs, 0).unwrap()
}

fn engine(algorithm: TotpAlgorithm, digits: u8) -> TotpEngine {
    let config = TotpConfig::new("Operator", algorithm).unwrap();
    TotpEngine::new(config.with_digits(digits).unwrap())
}

fn secret(bytes: &[u8]) -> TotpSecret {
    TotpSecret::from_bytes(bytes.to_vec()).unwrap()
}

#[test]
fn rfc_6238_vectors() {
    // Time, SHA1, SHA256 (RFC 6238, appendix B).
    let vectors = [
        (59, "94287082", "46119246"),
        (1_111_111_109, "07081804", "68084774"),
        (1_111_111_111, "14050471", "67062674"),
        (1_234_567_890, "89005924", "91819424"),
        (2_000_000_000, "69279037", "90698825"),
        (20_000_000_000, "65353130", "77737706"),
    ];
    let sha1 = engine(TotpAlgorithm::Sha1, 8);
    let sha256 = engine(TotpAlgorithm::Sha256, 8);
    for (time, sha1_code, sha256_code) in vectors {
        let code = sha1.generate_code(&secret(RFC_SHA1_KEY), at(time)).unwrap();
        assert_eq!(code, sha1_code, "SHA1 at {time}");
        let code = sha256
            .generate_code(&secret(RFC_SHA256_KEY), at(time))
            .unwrap();
        assert_eq!(code, sha256_code, "SHA256 at {time}");
    }
}

/// Synthetic vectors generated independently with Python's cryptography package.
/// For zero-based row i, use h = SHA1() or SHA256() and the listed digit count.
/// The seed is unpadded Base32 of key = bytes(range(i, i + h.digest_size)).
/// At t = 1_800_000_000 + 59 * i, the code is TOTP(key, digits, h, 30).generate(t).
#[test]
fn synthetic_totp_vectors_match_python_cryptography() {
    use TotpAlgorithm::{Sha1, Sha256};
    let vectors = [
        (
            Sha1,
            6,
            "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT",
            1_800_000_000,
            "861118",
        ),
        (
            Sha1,
            6,
            "AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU",
            1_800_000_059,
            "763164",
        ),
        (
            Sha1,
            6,
            "AIBQIBIGA4EASCQLBQGQ4DYQCEJBGFAV",
            1_800_000_118,
            "156145",
        ),
        (
            Sha1,
            6,
            "AMCAKBQHBAEQUCYMBUHA6EARCIJRIFIW",
            1_800_000_177,
            "245240",
        ),
        (
            Sha1,
            6,
            "AQCQMBYIBEFAWDANBYHRAEISCMKBKFQX",
            1_800_000_236,
            "524171",
        ),
        (
            Sha1,
            6,
            "AUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYY",
            1_800_000_295,
            "091601",
        ),
        (
            Sha1,
            8,
            "AYDQQCIKBMGA2DQPCAIREEYUCULBOGAZ",
            1_800_000_354,
            "95104273",
        ),
        (
            Sha1,
            8,
            "A4EASCQLBQGQ4DYQCEJBGFAVCYLRQGI2",
            1_800_000_413,
            "63738576",
        ),
        (
            Sha256,
            6,
            "BAEQUCYMBUHA6EARCIJRIFIWC4MBSGQ3DQOR4HZAEERCGJBFEYTQ",
            1_800_000_472,
            "924193",
        ),
        (
            Sha256,
            6,
            "BEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6IBBEIRSIJJGE4UA",
            1_800_000_531,
            "742070",
        ),
        (
            Sha256,
            6,
            "BIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPSAIJCEMSCKJRHFAUQ",
            1_800_000_590,
            "460954",
        ),
        (
            Sha256,
            6,
            "BMGA2DQPCAIREEYUCULBOGAZDINRYHI6D4QCCIRDEQSSMJZIFEVA",
            1_800_000_649,
            "968058",
        ),
        (
            Sha256,
            8,
            "BQGQ4DYQCEJBGFAVCYLRQGI2DMOB2HQ7EAQSEIZEEUTCOKBJFIVQ",
            1_800_000_708,
            "67609134",
        ),
        (
            Sha256,
            8,
            "BUHA6EARCIJRIFIWC4MBSGQ3DQOR4HZAEERCGJBFEYTSQKJKFMWA",
            1_800_000_767,
            "70414402",
        ),
    ];
    for (algorithm, digits, seed, time, code) in vectors {
        let engine = engine(algorithm, digits);
        let secret = TotpSecret::from_base32(seed).unwrap();
        assert_eq!(engine.generate_code(&secret, at(time)).unwrap(), code);
        let step = engine.verify_code_pure(&secret, code, at(time), None);
        assert_eq!(step.unwrap(), u64::try_from(time / 30).unwrap());
    }
}

#[test]
fn one_neighbour_step_is_accepted_and_the_next_is_not() {
    let engine = engine(TotpAlgorithm::Sha1, 6);
    let secret = secret(RFC_SHA1_KEY);
    let code = engine.generate_code(&secret, at(STEP_START)).unwrap();

    // Seconds from the start of the step the code belongs to.
    for offset in [-30, -1, 0, 29, 30, 59] {
        let step = engine.verify_code_pure(&secret, &code, at(STEP_START + offset), None);
        assert_eq!(step.unwrap(), STEP, "offset {offset}");
    }
    for offset in [-31, 60] {
        let result = engine.verify_code_pure(&secret, &code, at(STEP_START + offset), None);
        assert!(
            matches!(result, Err(AuthError::InvalidTotpCode)),
            "offset {offset}"
        );
    }
}

#[test]
fn code_is_accepted_once() {
    let engine = engine(TotpAlgorithm::Sha1, 6);
    let secret = secret(RFC_SHA1_KEY);
    let previous = engine.generate_code(&secret, at(STEP_START - 30)).unwrap();
    let code = engine.generate_code(&secret, at(STEP_START)).unwrap();
    let next = engine.generate_code(&secret, at(STEP_START + 30)).unwrap();

    let step = engine
        .verify_code_pure(&secret, &code, at(STEP_START), Some(STEP - 1))
        .unwrap();
    // The same code again, also while the clock is already in the next step, and an older code.
    for (candidate, time) in [
        (&code, STEP_START),
        (&code, STEP_START + 30),
        (&previous, STEP_START),
    ] {
        assert!(matches!(
            engine.verify_code_pure(&secret, candidate, at(time), Some(step)),
            Err(AuthError::TotpReplayDetected)
        ));
    }
    let next_step = engine.verify_code_pure(&secret, &next, at(STEP_START), Some(step));
    assert_eq!(next_step.unwrap(), STEP + 1);
}

#[test]
fn only_plain_digits_are_a_code() {
    let engine = engine(TotpAlgorithm::Sha1, 6);
    let secret = secret(RFC_SHA1_KEY);
    let code = engine.generate_code(&secret, at(STEP_START)).unwrap();

    let padded = format!(" {code}\n");
    assert!(
        engine
            .verify_code_pure(&secret, &padded, at(STEP_START), None)
            .is_ok()
    );
    let split = format!("{} {}", &code[..3], &code[3..]);
    let longer = format!("0{code}");
    let full_width: String = code
        .bytes()
        .map(|digit| char::from_u32(0xFF10 + u32::from(digit - b'0')).unwrap())
        .collect();
    for candidate in ["", &code[1..], &split, &longer, &full_width, "+12345"] {
        assert!(
            matches!(
                engine.verify_code_pure(&secret, candidate, at(STEP_START), None),
                Err(AuthError::InvalidTotpCode)
            ),
            "{candidate:?}"
        );
    }
}

#[test]
fn provisioning_uri_reads_back_without_loss() {
    let secret = secret(RFC_SHA256_KEY);
    for (issuer, account) in [
        (
            crate::test_text::get("totp_issuer"),
            crate::test_text::get("totp_account"),
        ),
        ("Books + Coffee & 100%", "anna+books@example.org"),
        ("a/b?c#d", "50%3A50"),
    ] {
        for (algorithm, library, digits, period) in [
            (TotpAlgorithm::Sha1, Algorithm::SHA1, 6, 30),
            (TotpAlgorithm::Sha256, Algorithm::SHA256, 8, 60),
        ] {
            let config = TotpConfig::new(issuer, algorithm)
                .and_then(|config| config.with_digits(digits))
                .and_then(|config| config.with_period_secs(period))
                .unwrap();
            let uri = TotpEngine::new(config)
                .provisioning_uri(account, &secret)
                .unwrap();
            let read = Totp::from_url(uri.expose_secret()).unwrap();
            assert_eq!(read.issuer(), Some(issuer));
            assert_eq!(read.account_name(), account);
            assert_eq!(read.secret().as_bytes(), RFC_SHA256_KEY);
            assert_eq!(read.algorithm(), library);
            assert_eq!((read.digits(), read.step()), (digits, period));
        }
    }
}

#[test]
fn provisioning_uri_writes_a_space_as_percent_20() {
    let engine = TotpEngine::new(TotpConfig::new("Northwind Club", TotpAlgorithm::Sha1).unwrap());
    let uri = engine
        .provisioning_uri("Anna P", &secret(RFC_SHA1_KEY))
        .unwrap();
    assert_eq!(
        uri.expose_secret(),
        "otpauth://totp/Northwind%20Club:Anna%20P\
         ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Northwind%20Club"
    );
}

#[test]
fn colon_is_refused_in_the_issuer_and_shown_as_a_dash_in_the_account() {
    assert!(matches!(
        TotpConfig::new("Northwind: Club", TotpAlgorithm::Sha1),
        Err(AuthError::InvalidTotpConfig(_))
    ));

    let engine = TotpEngine::new(TotpConfig::new("Acme", TotpAlgorithm::Sha1).unwrap());
    let (_, uri) = engine
        .generate_enrollment(crate::test_text::get("totp_account_input"))
        .unwrap();
    let read = Totp::from_url(uri.expose_secret()).unwrap();
    assert_eq!(read.issuer(), Some("Acme"));
    assert_eq!(
        read.account_name(),
        crate::test_text::get("totp_account_output")
    );
}

#[test]
fn settings_outside_the_standard_are_an_error_not_a_panic() {
    let secret = secret(RFC_SHA1_KEY);
    let valid = TotpConfig::new("Operator", TotpAlgorithm::Sha1).unwrap();
    let mut too_many_digits = valid.clone();
    too_many_digits.digits = 10;
    let mut zero_period = valid;
    zero_period.period_secs = 0;
    for config in [too_many_digits, zero_period] {
        let engine = TotpEngine::new(config);
        assert!(matches!(
            engine.generate_code(&secret, at(STEP_START)),
            Err(AuthError::InvalidTotpConfig(_))
        ));
        assert!(matches!(
            engine.verify_code_pure(&secret, "000000", at(STEP_START), None),
            Err(AuthError::InvalidTotpConfig(_))
        ));
    }
}

#[test]
fn debug_output_hides_the_secret() {
    let engine = engine(TotpAlgorithm::Sha1, 6);
    let (secret, uri) = engine.generate_enrollment("anna").unwrap();
    let encoded = secret.to_base32();
    let library = Totp::from_url(uri.expose_secret()).unwrap();
    let bytes = format!("{:?}", secret.expose_bytes());
    let hex: String = secret
        .expose_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let output = format!("{engine:?} {secret:?} {uri:?} {encoded:?} {library:?}");
    for leaked in [encoded.expose_secret(), &bytes, &hex] {
        assert!(!output.contains(leaked), "{output}");
    }
}
