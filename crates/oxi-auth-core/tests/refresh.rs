//! Cases of the refresh rule, one by one.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use oxi_auth_core::refresh::{
    RefreshDecision, RefreshLimits, RefreshRefusal, RefreshRow, RefreshTheft, RefreshTheftReason,
    RefreshToken, StoredRefresh,
};
use oxi_auth_core::{AuthError, OsEntropy, SealingKey, SealingKeyRing, SecretBytes, SecretString};
use serde::Deserialize;
use uuid::Uuid;

const SITE: &str = "https://a.example";

fn start() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap()
}

fn key(id: &str, byte: u8) -> SealingKey {
    SealingKey::from_bytes(id, [byte; 32]).unwrap()
}

fn ring() -> SealingKeyRing {
    SealingKeyRing::new(key("seal-v1", 7))
}

/// One session row and the server around it. `present` is what a store does under the row lock.
struct Session {
    row: RefreshRow,
    ring: SealingKeyRing,
    limits: RefreshLimits,
}

impl Session {
    fn open() -> Self {
        Self {
            row: RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, start()).unwrap(),
            ring: ring(),
            limits: RefreshLimits::default(),
        }
    }

    fn token(&self) -> SecretString {
        self.row.issue(&self.ring).unwrap()
    }

    fn present(&mut self, token: &SecretString, now: DateTime<Utc>) -> Answer {
        self.present_at(token, SITE, now)
    }

    fn present_at(&mut self, token: &SecretString, site: &str, now: DateTime<Utc>) -> Answer {
        let decision = match RefreshToken::parse(token) {
            Ok(token) => match self.row.verify(&token, &self.ring, site) {
                Ok(verified) => verified.decide(&self.limits, now),
                Err(refusal) => RefreshDecision::Refused(refusal),
            },
            Err(refusal) => RefreshDecision::Refused(refusal),
        };
        match decision {
            RefreshDecision::Rotate(next) => {
                self.row = next;
                Answer::New(self.token().expose_secret().to_owned())
            }
            RefreshDecision::Repeat(next) => {
                self.row = next;
                Answer::Same(self.token().expose_secret().to_owned())
            }
            RefreshDecision::Theft(RefreshTheft { session_id, reason }) => {
                assert_eq!(session_id, self.row.stored().session_id);
                self.close();
                Answer::Closed(reason)
            }
            RefreshDecision::Refused(refusal) => Answer::Refused(refusal),
        }
    }

    fn close(&mut self) {
        let mut stored = self.row.stored().clone();
        stored.closed = true;
        self.row = RefreshRow::from_stored(stored).unwrap();
    }

    fn retries(&self) -> i16 {
        self.row.stored().retries
    }
}

#[derive(Debug, PartialEq)]
enum Answer {
    New(String),
    Same(String),
    Closed(RefreshTheftReason),
    Refused(RefreshRefusal),
}

impl Answer {
    fn token(&self) -> SecretString {
        match self {
            Self::New(token) | Self::Same(token) => SecretString::from(token.as_str()),
            other => panic!("no token in {other:?}"),
        }
    }
}

fn seconds(n: i64) -> TimeDelta {
    TimeDelta::seconds(n)
}

#[test]
fn live_token_is_replaced_and_the_number_grows_by_one() {
    let mut session = Session::open();
    let mut token = session.token();
    for number in 1..=5 {
        assert_eq!(session.row.stored().counter, number);
        let now = start() + TimeDelta::days(number);
        let answer = session.present(&token, now);
        assert!(matches!(answer, Answer::New(_)), "{answer:?}");
        assert_eq!(session.row.stored().rotated_at, now);
        token = answer.token();
    }
}

#[test]
fn lost_answer_gives_the_same_token_three_times_and_the_fourth_closes() {
    let mut session = Session::open();
    let first = session.token();
    let lost = session.present(&first, start()).token();
    for minute in 1..=3 {
        let answer = session.present(&first, start() + TimeDelta::minutes(minute));
        assert_eq!(answer, Answer::Same(lost.expose_secret().to_owned()));
        assert_eq!(i64::from(session.retries()), minute);
    }
    assert_eq!(
        session.present(&first, start() + TimeDelta::minutes(4)),
        Answer::Closed(RefreshTheftReason::TooManyRepeats)
    );
    assert_eq!(
        session.present(&lost, start() + TimeDelta::minutes(4)),
        Answer::Refused(RefreshRefusal::Closed)
    );
}

#[test]
fn rotation_gives_the_repeats_back() {
    let mut session = Session::open();
    let first = session.token();
    let second = session.present(&first, start()).token();
    session.present(&first, start() + seconds(60));
    assert_eq!(session.retries(), 1);
    session.present(&second, start() + seconds(70));
    assert_eq!(session.retries(), 0);
}

#[test]
fn repeat_borders_are_exact() {
    let moment = TimeDelta::microseconds(1);
    let window = TimeDelta::minutes(5);
    for (after, retries, expected) in [
        (seconds(0), 0, Ok(0)),
        (seconds(10), 0, Ok(0)),
        (seconds(10), 3, Ok(3)),
        (seconds(10) + moment, 0, Ok(1)),
        (seconds(10) + moment, 2, Ok(3)),
        (
            seconds(10) + moment,
            3,
            Err(RefreshTheftReason::TooManyRepeats),
        ),
        (window, 0, Ok(1)),
        (window + moment, 0, Err(RefreshTheftReason::LateRepeat)),
        (
            TimeDelta::minutes(6),
            0,
            Err(RefreshTheftReason::LateRepeat),
        ),
        (TimeDelta::days(40), 0, Err(RefreshTheftReason::LateRepeat)),
    ] {
        let mut session = Session::open();
        let first = session.token();
        session.present(&first, start());
        let mut stored = session.row.stored().clone();
        stored.retries = retries;
        session.row = RefreshRow::from_stored(stored).unwrap();
        let answer = session.present(&first, start() + after);
        match expected {
            Ok(counted) => {
                assert!(matches!(answer, Answer::Same(_)), "{after}: {answer:?}");
                assert_eq!(session.retries(), counted, "{after}");
            }
            Err(reason) => assert_eq!(answer, Answer::Closed(reason), "{after}"),
        }
    }
}

#[test]
fn stolen_older_token_closes_the_session_even_at_once() {
    let mut session = Session::open();
    let stolen = session.token();
    let second = session.present(&stolen, start()).token();
    let live = session.present(&second, start()).token();
    assert_eq!(
        session.present(&stolen, start()),
        Answer::Closed(RefreshTheftReason::OldToken)
    );
    assert_eq!(
        session.present(&live, start()),
        Answer::Refused(RefreshRefusal::Closed)
    );
}

#[test]
fn five_refreshes_at_once_are_one_rotation_and_leave_the_phone_signed_in() {
    // The second set: replicas whose clocks differ by a few seconds in both directions.
    for clocks in [[0, 0, 0, 0, 0], [0, -4, 3, -9, 10]] {
        let mut session = Session::open();
        let token = session.token();
        let answers = clocks.map(|shift| session.present(&token, start() + seconds(shift)));
        assert!(matches!(answers[0], Answer::New(_)));
        let next = answers[0].token();
        for repeat in &answers[1..] {
            assert_eq!(*repeat, Answer::Same(next.expose_secret().to_owned()));
        }
        assert_eq!(session.row.stored().counter, 2);
        assert_eq!(session.retries(), 0);
        let later = start() + TimeDelta::hours(1);
        assert!(matches!(session.present(&next, later), Answer::New(_)));
    }
}

#[test]
fn clock_set_back_counts_repeats_and_never_closes_by_itself() {
    let mut session = Session::open();
    let first = session.token();
    let next = session.present(&first, start()).token();
    let back = start() - TimeDelta::days(1);
    for counted in 1..=3 {
        assert!(matches!(session.present(&first, back), Answer::Same(_)));
        assert_eq!(session.retries(), counted);
    }
    let mut thief = Session {
        row: session.row.clone(),
        ring: ring(),
        limits: session.limits,
    };
    assert_eq!(
        thief.present(&first, back),
        Answer::Closed(RefreshTheftReason::TooManyRepeats)
    );
    // The live token works on, and the rotation is measured by the new clock again.
    assert!(matches!(session.present(&next, back), Answer::New(_)));
    assert_eq!(session.row.stored().rotated_at, back);
}

#[test]
fn a_stranger_cannot_touch_the_session() {
    let mut session = Session::open();
    let token = session.token();
    let raw = URL_SAFE_NO_PAD.decode(token.expose_secret()).unwrap();
    let mut raised = raw.clone();
    let number = raw.len() - 33;
    raised[number] = 9;
    let raised = SecretString::new(URL_SAFE_NO_PAD.encode(raised));

    let mut foreign = Session::open();
    foreign.ring = SealingKeyRing::new(key("other-key", 7));
    let mut forged = session.row.stored().clone();
    forged.counter = 3;
    let forged = RefreshRow::from_stored(forged).unwrap();
    let forged = forged
        .issue(&SealingKeyRing::new(key("seal-v1", 8)))
        .unwrap();

    for (token, site, refusal) in [
        (&raised, SITE, RefreshRefusal::BadSignature),
        (&forged, SITE, RefreshRefusal::BadSignature),
        (&foreign.token(), SITE, RefreshRefusal::UnknownKey),
        (&token, "https://b.example", RefreshRefusal::OtherSite),
        (&token, "https://a.example/", RefreshRefusal::OtherSite),
        (&token, "", RefreshRefusal::OtherSite),
    ] {
        assert_eq!(
            session.present_at(token, site, start()),
            Answer::Refused(refusal)
        );
    }
    assert!(matches!(session.present(&token, start()), Answer::New(_)));
}

#[test]
fn number_above_the_row_is_refused_and_changes_nothing() {
    let mut session = Session::open();
    let restored = session.row.clone();
    let ahead = session.present(&session.token(), start()).token();
    session.row = restored;
    assert_eq!(
        session.present(&ahead, start()),
        Answer::Refused(RefreshRefusal::AheadOfSession)
    );
    assert_eq!(session.row.stored().counter, 1);
}

#[test]
fn token_belongs_to_one_session_and_one_site() {
    let session = Session::open();
    let token = RefreshToken::parse(&session.token()).unwrap();
    // Same salt and number on purpose: only the changed field may cause the refusal.
    let mut other_session = session.row.stored().clone();
    other_session.session_id = Uuid::now_v7();
    let mut moved = session.row.stored().clone();
    moved.origin = "https://b.example".to_owned();
    for stored in [other_session, moved] {
        let site = stored.origin.clone();
        let row = RefreshRow::from_stored(stored).unwrap();
        assert_eq!(
            row.verify(&token, &session.ring, &site).unwrap_err(),
            RefreshRefusal::BadSignature
        );
    }
}

#[test]
fn changing_the_server_key_signs_nobody_out_and_a_revoked_key_is_refused() {
    let mut session = Session::open();
    let old = session.token();

    // Step one: the replica knows the next key but still signs with the old one.
    session.ring.add_decryption_key(key("seal-v2", 9)).unwrap();
    assert_eq!(session.token().expose_secret(), old.expose_secret());

    // Step two: the next key signs, tokens of the old one are accepted, also as a repeat.
    session.ring = SealingKeyRing::new(key("seal-v2", 9));
    session.ring.add_decryption_key(key("seal-v1", 7)).unwrap();
    let new = session.present(&old, start()).token();
    assert_eq!(
        session.present(&old, start() + seconds(30)),
        Answer::Same(new.expose_secret().to_owned())
    );

    // Step three: the old key is revoked.
    session.ring = SealingKeyRing::new(key("seal-v2", 9));
    assert_eq!(
        session.present(&old, start() + seconds(31)),
        Answer::Refused(RefreshRefusal::UnknownKey)
    );
    assert!(matches!(
        session.present(&new, start() + seconds(32)),
        Answer::New(_)
    ));
}

#[test]
fn answer_repeated_across_a_key_change_leaves_both_copies_working() {
    let mut session = Session::open();
    let first = session.token();
    let signed_old = session.present(&first, start()).token();
    session.ring.rotate(key("seal-v2", 9)).unwrap();
    let signed_new = session.present(&first, start() + seconds(1)).token();
    assert_ne!(signed_old.expose_secret(), signed_new.expose_secret());
    let next = session.present(&signed_old, start() + seconds(2)).token();
    assert_eq!(
        session.present(&signed_new, start() + seconds(3)),
        Answer::Same(next.expose_secret().to_owned())
    );
}

#[test]
fn every_changed_bit_and_character_is_refused() {
    let mut session = Session::open();
    let token = session.token();
    let text = token.expose_secret();
    let raw = URL_SAFE_NO_PAD.decode(text).unwrap();
    for bit in 0..raw.len() * 8 {
        let mut changed = raw.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        let changed = SecretString::new(URL_SAFE_NO_PAD.encode(changed));
        let answer = session.present(&changed, start());
        assert!(
            matches!(answer, Answer::Refused(_)),
            "bit {bit}: {answer:?}"
        );
    }
    for bit in 0..text.len() * 8 {
        let mut changed = text.as_bytes().to_vec();
        changed[bit / 8] ^= 1 << (bit % 8);
        let Ok(changed) = String::from_utf8(changed) else {
            continue;
        };
        let answer = session.present(&changed.into(), start());
        assert!(matches!(answer, Answer::Refused(_)), "text bit {bit}");
    }
    assert!(matches!(session.present(&token, start()), Answer::New(_)));
}

#[test]
fn text_of_another_shape_is_malformed() {
    let token = Session::open().token();
    let text = token.expose_secret();
    let mut variants: Vec<String> = (0..text.len()).map(|n| text[..n].to_owned()).collect();
    variants.extend([
        format!("{text}="),
        format!("{text}A"),
        format!(" {text}"),
        format!("{text}\n"),
        "A".repeat(1 << 20),
        // Number 0 does not exist.
        URL_SAFE_NO_PAD.encode([&[1, 1, b'k'][..], &[0; 16 + 8 + 32]].concat()),
        // Negative as a signed number.
        URL_SAFE_NO_PAD.encode([&[1, 1, b'k'][..], &[0xff; 16 + 8 + 32]].concat()),
        // Key id is not text.
        URL_SAFE_NO_PAD.encode([&[1, 1, 0xff][..], &[1; 16 + 8 + 32]].concat()),
    ]);
    for version in [0, 2, 0xff] {
        let mut raw = URL_SAFE_NO_PAD.decode(text).unwrap();
        raw[0] = version;
        variants.push(URL_SAFE_NO_PAD.encode(raw));
    }
    for variant in variants {
        assert_eq!(
            RefreshToken::parse(&variant.as_str().into()).unwrap_err(),
            RefreshRefusal::Malformed,
            "{} characters",
            variant.len()
        );
    }
}

#[test]
fn database_alone_or_key_alone_cannot_build_a_token() {
    let session = Session::open();
    let real = session.token();
    let refused = |token: &SecretString| {
        let token = RefreshToken::parse(token).unwrap();
        session.row.verify(&token, &session.ring, SITE).unwrap_err()
    };

    // The whole row leaked, the server key did not: every key the thief can take from the row.
    let salt: [u8; 32] = session
        .row
        .stored()
        .salt
        .expose_secret()
        .try_into()
        .unwrap();
    for guess in [[0; 32], salt] {
        let ring = SealingKeyRing::new(SealingKey::from_bytes("seal-v1", guess).unwrap());
        assert_eq!(
            refused(&session.row.issue(&ring).unwrap()),
            RefreshRefusal::BadSignature
        );
    }

    // The server key leaked together with a real token, the salt did not.
    for guess in [vec![0; 32], vec![7; 32]] {
        let mut stored = session.row.stored().clone();
        stored.salt = SecretBytes::new(guess);
        let row = RefreshRow::from_stored(stored).unwrap();
        assert_eq!(
            refused(&row.issue(&session.ring).unwrap()),
            RefreshRefusal::BadSignature
        );
    }

    // Both together do build it: the two checks above fail for the right reason.
    let both = session.row.issue(&ring()).unwrap();
    assert_eq!(both.expose_secret(), real.expose_secret());
}

#[test]
fn salt_is_fresh_for_every_session() {
    let salts = [Session::open(), Session::open()].map(|s| s.row.stored().salt.clone());
    assert!(!salts[0].ct_eq(&salts[1]));
    assert!(!salts[0].ct_eq(&SecretBytes::new(vec![0; 32])));
}

#[test]
fn debug_output_shows_neither_token_nor_salt() {
    let session = Session::open();
    let issued = session.token();
    let token = RefreshToken::parse(&issued).unwrap();
    let verified = session.row.verify(&token, &session.ring, SITE).unwrap();
    let decision = verified.decide(&session.limits, start());
    let output = format!("{issued:?} {issued} {token:?} {verified:?} {decision:?}");

    let raw = URL_SAFE_NO_PAD.decode(issued.expose_secret()).unwrap();
    let mac = &raw[raw.len() - 32..];
    let salt = session.row.stored().salt.expose_secret();
    assert!(!output.contains(issued.expose_secret()));
    for secret in [mac, salt] {
        assert!(!output.contains(&hex::encode(secret)));
        assert!(!output.contains(&URL_SAFE_NO_PAD.encode(secret)));
        assert!(!output.contains(&format!("{secret:?}")));
    }
    assert!(output.contains("RefreshToken([REDACTED])"));
}

#[test]
fn limits_can_only_be_tightened() {
    let window = TimeDelta::minutes(5);
    let tick = TimeDelta::nanoseconds(1);
    let agreed = RefreshLimits::new(seconds(10), window, 3).unwrap();
    assert_eq!(agreed, RefreshLimits::default());
    RefreshLimits::new(seconds(0), seconds(0), 0).unwrap();
    RefreshLimits::new(seconds(10), seconds(10), 0).unwrap();
    for (free, window, repeats) in [
        (seconds(10) + tick, window, 3),
        (-tick, window, 3),
        (seconds(10), window + tick, 3),
        (seconds(10), seconds(10) - tick, 3),
        (seconds(10), window, 4),
        (seconds(10), window, -1),
    ] {
        assert!(matches!(
            RefreshLimits::new(free, window, repeats),
            Err(AuthError::InvalidConfig(_))
        ));
    }
}

#[test]
fn tightened_limits_are_obeyed() {
    let mut session = Session::open();
    session.limits = RefreshLimits::new(seconds(2), seconds(60), 1).unwrap();
    let first = session.token();
    session.present(&first, start());
    session.present(&first, start() + seconds(2));
    assert_eq!(session.retries(), 0);
    session.present(&first, start() + seconds(3));
    assert_eq!(session.retries(), 1);
    assert_eq!(
        session.present(&first, start() + seconds(4)),
        Answer::Closed(RefreshTheftReason::TooManyRepeats)
    );
}

#[test]
fn broken_stored_row_is_an_error() {
    let good = Session::open().row.stored().clone();
    let broken: [fn(&mut StoredRefresh); 7] = [
        |row| row.origin.clear(),
        |row| row.salt = SecretBytes::new(vec![1; 31]),
        |row| row.salt = SecretBytes::new(Vec::new()),
        |row| row.counter = 0,
        |row| row.counter = i64::MAX,
        |row| row.retries = -1,
        |row| row.retries = 4,
    ];
    for break_row in broken {
        let mut row = good.clone();
        break_row(&mut row);
        assert!(matches!(
            RefreshRow::from_stored(row),
            Err(AuthError::Serialization(_))
        ));
    }
}

#[derive(Deserialize)]
struct Example {
    name: String,
    key_id: String,
    key_hex: String,
    salt_hex: String,
    session_id: Uuid,
    counter: i64,
    origin: String,
    token: String,
}

/// Tokens of format 1 live for weeks on phones: every later version of the module must accept
/// these. Never regenerate the file, only add to it.
#[test]
fn published_examples_are_accepted() {
    let examples: Vec<Example> =
        serde_json::from_str(include_str!("vectors/refresh_token_v1.json")).unwrap();
    assert_eq!(examples.len(), 3);
    for example in examples {
        let name = &example.name;
        let mut ring = SealingKeyRing::new(key("newer-key", 1));
        ring.add_decryption_key(SealingKey::from_hex(&example.key_id, &example.key_hex).unwrap())
            .unwrap();
        let row = RefreshRow::from_stored(StoredRefresh {
            session_id: example.session_id,
            origin: example.origin.clone(),
            salt: SecretBytes::new(hex::decode(&example.salt_hex).unwrap()),
            counter: example.counter,
            retries: 0,
            rotated_at: start(),
            closed: false,
        })
        .unwrap();
        let token = RefreshToken::parse(&example.token.as_str().into()).unwrap();
        assert_eq!(token.session_id(), example.session_id, "{name}");
        let decision = row
            .verify(&token, &ring, &example.origin)
            .unwrap()
            .decide(&RefreshLimits::default(), start());
        assert!(matches!(decision, RefreshDecision::Rotate(_)), "{name}");
        assert!(example.token.len() <= 163, "{name}");
    }
}
