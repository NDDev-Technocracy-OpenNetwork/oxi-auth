//! Marks of known devices: who is recognised, at what level, for how long, and what a forger can do.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::device::{DEVICE_MARK_DAYS, DeviceLevel, DeviceMark, MAX_PEOPLE_PER_DEVICE};
use oxi_auth_core::secret::SealingKey;
use oxi_auth_core::{OsEntropy, SealingKeyRing};
use uuid::Uuid;

fn noon() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap()
}

fn ring() -> SealingKeyRing {
    SealingKeyRing::new(SealingKey::from_bytes("seal-v1", [1; 32]).unwrap())
}

fn remember_level(
    mark: &DeviceMark,
    ring: &SealingKeyRing,
    person: Uuid,
    level: DeviceLevel,
    at: DateTime<Utc>,
) -> DeviceMark {
    let mark = mark.remember(ring, person, level, &OsEntropy, at).unwrap();
    // Every mark in these tests has been to the client and back.
    DeviceMark::parse(mark.encode().expose_secret())
}

fn remember(
    mark: &DeviceMark,
    ring: &SealingKeyRing,
    person: Uuid,
    at: DateTime<Utc>,
) -> DeviceMark {
    remember_level(mark, ring, person, DeviceLevel::FirstStep, at)
}

fn knows(mark: &DeviceMark, person: Uuid, at: DateTime<Utc>) -> bool {
    mark.recognise(&ring(), person, DeviceLevel::FirstStep, at)
        .is_some()
}

#[test]
fn a_device_knows_only_the_person() {
    let [reader, other] = [1, 2].map(Uuid::from_u128);
    let mark = remember(&DeviceMark::default(), &ring(), reader, noon());
    assert!(knows(&mark, reader, noon()));
    assert!(!knows(&mark, other, noon()));
    let foreign = SealingKeyRing::new(SealingKey::from_bytes("seal-v1", [2; 32]).unwrap());
    assert!(
        mark.recognise(&foreign, reader, DeviceLevel::FirstStep, noon())
            .is_none()
    );
}

#[test]
fn first_step_mark_never_counts_for_second_factor_and_does_not_downgrade_it() {
    let reader = Uuid::from_u128(1);
    let first = remember_level(
        &DeviceMark::default(),
        &ring(),
        reader,
        DeviceLevel::FirstStep,
        noon(),
    );
    assert!(
        first
            .recognise(&ring(), reader, DeviceLevel::FirstStep, noon())
            .is_some()
    );
    assert!(
        first
            .recognise(&ring(), reader, DeviceLevel::SecondFactor, noon())
            .is_none()
    );

    // Passing a second factor upgrades the device to SecondFactor with a fresh number.
    let second = remember_level(&first, &ring(), reader, DeviceLevel::SecondFactor, noon());
    let sf_number = second
        .recognise(&ring(), reader, DeviceLevel::SecondFactor, noon())
        .expect("recognised for second factor");
    assert_eq!(
        second.recognise(&ring(), reader, DeviceLevel::FirstStep, noon()),
        Some(sf_number)
    );

    // A later password reset or email confirmation (FirstStep) keeps the live SecondFactor level
    // and the exact same DeviceNumber (neither downgrading nor minting a fresh SF counter).
    let later = noon() + Duration::days(3);
    let after_recovery = remember_level(&second, &ring(), reader, DeviceLevel::FirstStep, later);
    assert_eq!(
        after_recovery.recognise(&ring(), reader, DeviceLevel::SecondFactor, later),
        Some(sf_number)
    );
    // Its expiry is NOT extended beyond the original SecondFactor issue day.
    let year = Duration::days(i64::from(DEVICE_MARK_DAYS));
    assert!(
        after_recovery
            .recognise(&ring(), reader, DeviceLevel::SecondFactor, noon() + year)
            .is_some()
    );
    assert!(
        after_recovery
            .recognise(
                &ring(),
                reader,
                DeviceLevel::SecondFactor,
                noon() + year + Duration::days(1)
            )
            .is_none()
    );
}

#[test]
fn a_mark_lives_for_a_year() {
    let reader = Uuid::from_u128(1);
    let mark = remember(&DeviceMark::default(), &ring(), reader, noon());
    let year = Duration::days(i64::from(DEVICE_MARK_DAYS));
    assert!(knows(&mark, reader, noon() + year));
    assert!(!knows(&mark, reader, noon() + year + Duration::days(1)));
    // Another copy of the server may be a little behind midnight, but not by days.
    assert!(knows(&mark, reader, noon() - Duration::days(1)));
    assert!(!knows(&mark, reader, noon() - Duration::days(2)));
}

#[test]
fn the_sixth_person_takes_the_place_of_the_oldest() {
    let people: Vec<Uuid> = (1..=6).map(Uuid::from_u128).collect();
    let mut mark = DeviceMark::default();
    for person in &people {
        mark = remember(&mark, &ring(), *person, noon());
    }
    let known: Vec<bool> = people
        .iter()
        .map(|person| knows(&mark, *person, noon()))
        .collect();
    assert_eq!(known, [false, true, true, true, true, true]);

    // Someone who comes back is moved to the end and does not push anybody out.
    let second = people[1];
    let before = mark.recognise(&ring(), second, DeviceLevel::FirstStep, noon());
    mark = remember(&mark, &ring(), second, noon());
    assert!(
        people[1..]
            .iter()
            .all(|person| knows(&mark, *person, noon()))
    );
    assert_ne!(
        before,
        mark.recognise(&ring(), second, DeviceLevel::FirstStep, noon())
    );
    mark = remember(&mark, &ring(), people[0], noon());
    assert!(knows(&mark, second, noon()) && !knows(&mark, people[2], noon()));
}

#[test]
fn a_new_server_key_keeps_known_devices() {
    let [early, late] = [1, 2].map(Uuid::from_u128);
    let mark = remember(&DeviceMark::default(), &ring(), early, noon());
    let mut rotated = SealingKeyRing::new(SealingKey::from_bytes("seal-v2", [3; 32]).unwrap());
    rotated
        .add_decryption_key(SealingKey::from_bytes("seal-v1", [1; 32]).unwrap())
        .unwrap();
    let mark = remember(&mark, &rotated, late, noon());
    for person in [early, late] {
        assert!(
            mark.recognise(&rotated, person, DeviceLevel::FirstStep, noon())
                .is_some()
        );
    }
    // Without the old key its records match nobody, and the rest works.
    let only_new = SealingKeyRing::new(SealingKey::from_bytes("seal-v2", [3; 32]).unwrap());
    assert!(
        mark.recognise(&only_new, early, DeviceLevel::FirstStep, noon())
            .is_none()
    );
    assert!(
        mark.recognise(&only_new, late, DeviceLevel::FirstStep, noon())
            .is_some()
    );
}

#[test]
fn a_changed_mark_is_an_unknown_device() {
    let reader = Uuid::from_u128(1);
    let mark = remember(&DeviceMark::default(), &ring(), reader, noon());
    let raw = URL_SAFE_NO_PAD
        .decode(mark.encode().expose_secret())
        .unwrap();
    for bit in 0..raw.len() * 8 {
        let mut changed = raw.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        let changed = DeviceMark::parse(&URL_SAFE_NO_PAD.encode(changed));
        assert!(!knows(&changed, reader, noon()), "bit {bit}");
        assert!(
            changed
                .recognise(&ring(), reader, DeviceLevel::SecondFactor, noon())
                .is_none(),
            "bit {bit} must not elevate to SecondFactor"
        );
    }
    for cut in 0..raw.len() {
        let short = DeviceMark::parse(&URL_SAFE_NO_PAD.encode(&raw[..cut]));
        assert!(!knows(&short, reader, noon()), "{cut} bytes");
    }
    for junk in [
        "",
        "=",
        "AQ",
        crate::test_text::get("device_string"),
        &"A".repeat(10_000),
    ] {
        // A sign-in with junk instead of a mark goes on and gets a good one.
        let mark = remember(&DeviceMark::parse(junk), &ring(), reader, noon());
        assert!(knows(&mark, reader, noon()), "{junk:.10}");
    }
}

#[test]
fn a_mark_names_nobody() {
    let reader = Uuid::now_v7();
    let mark = remember(&DeviceMark::default(), &ring(), reader, noon()).encode();
    let raw = URL_SAFE_NO_PAD.decode(mark.expose_secret()).unwrap();
    assert!(!raw.windows(16).any(|part| part == reader.as_bytes()));
    // The time of day is not there: two marks of one day carry the same date.
    let day = |at| {
        let mark = remember(&DeviceMark::default(), &ring(), reader, at).encode();
        let raw = URL_SAFE_NO_PAD.decode(mark.expose_secret()).unwrap();
        raw[raw.len() - 36..raw.len() - 32].to_vec()
    };
    assert_eq!(day(noon()), day(noon() + Duration::hours(11)));
}

#[test]
fn the_longest_mark_fits_a_cookie() {
    let long_id = "k".repeat(64);
    let ring = SealingKeyRing::new(SealingKey::from_bytes(&long_id, [1; 32]).unwrap());
    let mut mark = DeviceMark::default();
    for person in 1..=MAX_PEOPLE_PER_DEVICE as u128 {
        mark = remember(&mark, &ring, Uuid::from_u128(person), noon());
    }
    let encoded = mark.encode();
    assert_eq!(encoded.expose_secret().len(), 788);
    let first = mark.recognise(&ring, Uuid::from_u128(1), DeviceLevel::FirstStep, noon());
    assert!(first.is_some());
}
