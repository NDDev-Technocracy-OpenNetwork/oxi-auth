//! Launch data of Telegram Mini Apps and the number of a person.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use oxi_auth_core::oauth::{
    TelegramEnvironment, TelegramUserId, VerifiedTelegramUser, telegram_pinned_ed25519_key,
    verify_telegram_miniapp_ed25519, verify_telegram_miniapp_hmac,
};
use oxi_auth_core::{AuthError, SecretString};
use sha2::Sha256;

const BOT_ID: &str = "123456";
const TOKEN: &str = "123456:TEST-TOKEN";
const MAX_AGE: i64 = 300;

fn now() -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000, 0).unwrap()
}

fn telegram_key() -> SigningKey {
    SigningKey::from_bytes(&[0x33; 32])
}

fn mac(key: &[u8], message: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn encoded(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

fn user(id: &str) -> String {
    format!(r#"{{"id":{id},"first_name":"Fixture","username":"a","language_code":"kk"}}"#)
}

/// What Telegram puts into a launch of a Mini App.
#[derive(Clone)]
struct Launch {
    fields: Vec<(&'static str, String)>,
    token: &'static str,
}

impl Launch {
    fn new(auth_date: i64, user_json: String) -> Self {
        Self {
            fields: vec![
                ("auth_date", auth_date.to_string()),
                ("query_id", "AAA".to_owned()),
                ("user", user_json),
            ],
            token: TOKEN,
        }
    }

    fn good() -> Self {
        Self::new(now().timestamp(), user("42"))
    }

    /// Launch data with both signatures, the way current apps send it.
    fn signed(&self) -> String {
        let mut fields = self.fields.clone();
        fields.sort();
        let lines = |fields: &[(&str, String)]| {
            let lines: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
            lines.join("\n")
        };
        let third_party = format!("{BOT_ID}:WebAppData\n{}", lines(&fields));
        let signature = telegram_key().sign(third_party.as_bytes()).to_bytes();
        fields.push(("signature", URL_SAFE_NO_PAD.encode(signature)));
        fields.sort();
        let secret = mac(b"WebAppData", self.token);
        let hash = hex::encode(mac(&secret, &lines(&fields)));
        fields.push(("hash", hash));
        let pairs: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("{k}={}", encoded(v)))
            .collect();
        pairs.join("&")
    }
}

fn by_hmac(data: &str) -> Result<VerifiedTelegramUser, AuthError> {
    verify_telegram_miniapp_hmac(data, &SecretString::new(TOKEN), BOT_ID, MAX_AGE, now())
}

fn by_ed25519(data: &str) -> Result<VerifiedTelegramUser, AuthError> {
    let key = telegram_key().verifying_key();
    verify_telegram_miniapp_ed25519(data, BOT_ID, &key, MAX_AGE, now())
}

/// The nine launches of the review and more. Both checks must agree, except where noted.
#[test]
fn launch_data_is_accepted_only_as_telegram_signed_it() {
    let good = Launch::good().signed();
    let at = |seconds: i64| Launch::new(now().timestamp() + seconds, user("42")).signed();
    let mut other_bot = Launch::good();
    other_bot.token = "1:OTHER";
    let mut dateless = Launch::good();
    dateless.fields.remove(0);
    let mut userless = Launch::good();
    userless.fields.pop();
    let mut with_new_field = Launch::good();
    with_new_field
        .fields
        .push(("start_param", "x y+z".to_owned()));
    let without = |field: &str| {
        let kept: Vec<&str> = good
            .split('&')
            .filter(|pair| !pair.starts_with(&format!("{field}=")))
            .collect();
        kept.join("&")
    };

    for (case, data, hmac, ed25519) in [
        ("good", good.clone(), true, true),
        (
            "a field we do not know",
            with_new_field.signed(),
            true,
            true,
        ),
        (
            "user changed",
            good.replace("%3A42%2C", "%3A43%2C"),
            false,
            false,
        ),
        // The third-party signature does not depend on the token.
        ("signed with another bot", other_bot.signed(), false, true),
        ("an hour old", at(-3600), false, false),
        ("exactly at the limit", at(-MAX_AGE), true, true),
        ("a second over the limit", at(-MAX_AGE - 1), false, false),
        ("an hour ahead", at(3600), false, false),
        ("a minute ahead", at(60), true, true),
        (
            "second user added after signing",
            format!("{good}&user={}", encoded(&user("43"))),
            false,
            false,
        ),
        (
            "second user added before",
            format!("user={}&{good}", encoded(&user("43"))),
            false,
            false,
        ),
        (
            "field added after signing",
            format!("{good}&is_admin=1"),
            false,
            false,
        ),
        ("no hash", without("hash"), false, true),
        // `hash` covers `signature`, and a check never falls back to the other one.
        ("no signature", without("signature"), false, false),
        ("no date", dateless.signed(), false, false),
        ("no user", userless.signed(), false, false),
        ("empty", String::new(), false, false),
        (
            "too long",
            format!("{good}&a={}", "x".repeat(8192)),
            false,
            false,
        ),
    ] {
        assert_eq!(by_hmac(&data).is_ok(), hmac, "HMAC: {case}");
        assert_eq!(by_ed25519(&data).is_ok(), ed25519, "Ed25519: {case}");
    }
}

#[test]
fn one_launch_has_one_marker_however_it_is_written_and_checked() {
    let good = Launch::good().signed();
    let first = by_hmac(&good).unwrap();
    assert_eq!(first.user_id.to_string(), "42");

    let (rest, hash) = good.rsplit_once("&hash=").unwrap();
    let mut reversed: Vec<&str> = good.split('&').collect();
    reversed.reverse();
    for (case, again) in [
        (
            "capitals",
            by_hmac(&format!("{rest}&hash={}", hash.to_uppercase())),
        ),
        ("spaces", by_hmac(&format!("{rest}&hash=+{hash}+"))),
        ("another order", by_hmac(&reversed.join("&"))),
        ("another check", by_ed25519(&good)),
        (
            "another check, false hash",
            by_ed25519(&format!("{rest}&hash=00")),
        ),
    ] {
        let again = again.unwrap_or_else(|err| panic!("{case}: {err}"));
        assert_eq!(again.assertion_digest, first.assertion_digest, "{case}");
    }

    let next = Launch::new(now().timestamp() - 1, user("42")).signed();
    assert_ne!(
        by_hmac(&next).unwrap().assertion_digest,
        first.assertion_digest
    );
}

/// The marker must not disappear while the same data still passes.
#[test]
fn the_marker_outlives_the_launch_data() {
    for age in [-60, 0, 100, MAX_AGE] {
        let data = Launch::new(now().timestamp() - age, user("42")).signed();
        let window = by_hmac(&data).unwrap().replay_window_secs;
        let passes_at = |seconds: i64| {
            let later = now() + Duration::seconds(seconds);
            let token = SecretString::new(TOKEN);
            verify_telegram_miniapp_hmac(&data, &token, BOT_ID, MAX_AGE, later).is_ok()
        };
        let window = i64::try_from(window).unwrap();
        assert!(
            passes_at(window - 1),
            "age {age}: the marker lives too long"
        );
        assert!(
            !passes_at(window),
            "age {age}: the marker is gone too early"
        );
    }
}

#[test]
fn a_number_of_a_person_has_one_spelling_and_a_known_size() {
    for (written, number) in [
        ("42", "42"),
        ("\"42\"", "42"),
        ("4503599627370495", "4503599627370495"),
        ("\"4503599627370495\"", "4503599627370495"),
    ] {
        let id: TelegramUserId = serde_json::from_str(written).unwrap();
        assert_eq!(id.to_string(), number);
        let launch = Launch::new(now().timestamp(), user(written)).signed();
        assert_eq!(by_hmac(&launch).unwrap().user_id, id);
    }
    for wrong in [
        "0",
        "-42",
        "42.0",
        "4.2e1",
        "4503599627370496",
        // `sub` from the example in Telegram's documentation.
        "1234123412341234123",
        "\"1234123412341234123\"",
        "\"042\"",
        "\"+42\"",
        "\" 42\"",
        "\"\"",
        "null",
        "true",
        "[42]",
    ] {
        assert!(
            serde_json::from_str::<TelegramUserId>(wrong).is_err(),
            "{wrong}"
        );
        let launch = Launch::new(now().timestamp(), user(wrong)).signed();
        assert!(by_hmac(&launch).is_err(), "{wrong}");
    }
}

#[test]
fn people_of_the_test_servers_are_other_people() {
    let [real, test] = [TelegramEnvironment::Production, TelegramEnvironment::Test];
    assert_eq!(real.issuer(), "https://oauth.telegram.org");
    assert_ne!(real.issuer(), test.issuer());
    assert_ne!(
        telegram_pinned_ed25519_key(real).unwrap(),
        telegram_pinned_ed25519_key(test).unwrap()
    );
}
