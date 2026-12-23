//! Proofs, rules, and trusted places.

use std::net::IpAddr;

use oxi_auth_core::contact::ContactKind;
use oxi_auth_core::sign_in::{
    ConfirmingStep, DEFAULT_REMEMBER_DAYS, FirstStep, Network, PlaceError, Proof, Proofs,
    SignInRules, TrustedPlaceRule, TrustedPlaces, Whereabouts,
};

#[test]
fn a_proof_is_read_back_as_it_was_written() {
    let all = [
        Proof::Password,
        Proof::EmailCode,
        Proof::PhoneCode,
        Proof::External("apple".to_owned()),
        Proof::Own("ticket".to_owned()),
        Proof::Totp,
        Proof::RecoveryCode,
        Proof::Passkey,
        Proof::ScreenPin,
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    let read = Proofs::parse(texts.iter().map(String::as_str));
    assert_eq!(read, all.into_iter().collect());
    for unknown in ["", "PWD", "oauth", "oauth:", "own:", "sms:7", "password"] {
        assert_eq!(Proof::parse(unknown), None, "{unknown}");
    }
}

#[test]
fn rules_that_cannot_work_stop_the_start() {
    let default = SignInRules::default();
    default.validate().unwrap();
    assert!(!default.is_open(FirstStep::PhoneCode));
    assert!(!default.starts_with(&Proof::PhoneCode));
    assert_eq!(default.remember_days, Some(DEFAULT_REMEMBER_DAYS));
    assert_eq!(serde_json::from_str::<SignInRules>("{}").unwrap(), default);
    assert!(serde_json::from_str::<SignInRules>(r#"{"remember": 3}"#).is_err());
    for (why, spoil) in [
        ("ways", (|r| r.ways.clear()) as fn(&mut SignInRules)),
        ("ways", |r| r.ways.push(FirstStep::Password)),
        ("proves nothing", |r| r.ways = vec![FirstStep::Own]),
        ("addresses", |r| r.addresses.push(ContactKind::Phone)),
        ("needs `email`", |r| r.addresses = vec![ContactKind::Phone]),
        ("needs `phone`", |r| {
            r.ways.push(FirstStep::PhoneCode);
            r.addresses = vec![ContactKind::Email];
        }),
        ("a kind of address", |r| {
            r.addresses.clear();
            r.ways = vec![FirstStep::Password];
            r.email_code_counts = false;
        }),
        ("after_external", |r| {
            r.ways = vec![FirstStep::Password];
            r.email_code_counts = false;
            r.email_code_counts_after_external = true;
        }),
        ("remember_days", |r| r.remember_days = Some(0)),
        ("remember_days", |r| r.remember_days = Some(366)),
        ("by_default", |r| {
            r.remember_days = None;
            r.remember_by_default = true;
        }),
        ("confirmation_secs", |r| r.confirmation_secs = 59),
        ("confirmation_secs", |r| r.confirmation_secs = 3601),
        ("confirm_with", |r| r.confirm_with = Some(Vec::new())),
        ("confirm_with", |r| {
            r.confirm_with = Some(vec![ConfirmingStep::ScreenPin; 2]);
        }),
    ] {
        let mut rules = default.clone();
        spoil(&mut rules);
        let error = rules.validate().unwrap_err().to_string();
        assert!(error.contains(why), "{why}: {error}");
    }
}

/// Some projects have no phones: nobody signs in with a phone number there.
#[test]
fn a_project_without_phones_and_with_a_second_step_every_time() {
    let rules: SignInRules = serde_json::from_str(
        r#"{"ways": ["password"], "addresses": ["email"], "remember_days": null,
            "confirm_with": ["screen_pin"]}"#,
    )
    .unwrap();
    rules.validate().unwrap();
    assert!(rules.admits_address(ContactKind::Email));
    assert!(!rules.admits_address(ContactKind::Phone));
    rules.require_address(ContactKind::Email).unwrap();
    let refused = rules.require_address(ContactKind::Phone).unwrap_err();
    assert_eq!(refused.code(), "way_turned_off");
    assert_eq!(rules.remember_days, None);
}

#[test]
fn sign_in_rule_presets_validate_and_match_contract() {
    let general = SignInRules::general();
    general.validate().unwrap();
    assert_eq!(general, SignInRules::default());
    assert_eq!(
        general.ways,
        vec![
            FirstStep::EmailCode,
            FirstStep::Password,
            FirstStep::Passkey,
            FirstStep::External,
        ]
    );
    assert!(general.email_code_counts);
    assert!(!general.passkey_is_required_once_added);
    assert!(!general.second_step_required);
    assert_eq!(general.remember_days, Some(DEFAULT_REMEMBER_DAYS));

    let staff = SignInRules::staff_admin();
    staff.validate().unwrap();
    assert_eq!(staff.ways, vec![FirstStep::Password, FirstStep::Passkey]);
    assert_eq!(staff.addresses, vec![ContactKind::Email]);
    assert!(staff.email_code_counts);
    assert!(!staff.email_code_counts_after_external);
    assert!(!staff.passkey_is_required_once_added);
    assert!(staff.second_step_required);
    assert_eq!(staff.remember_days, None);
    assert!(!staff.remember_by_default);
    assert!(staff.starts_with(&Proof::Password));
    assert!(staff.starts_with(&Proof::Passkey));
    assert!(!staff.starts_with(&Proof::EmailCode));
    assert!(!staff.starts_with(&Proof::External("google".to_owned())));

    let serialized = serde_json::to_string(&staff).unwrap();
    let roundtrip: SignInRules = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, staff);
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn a_network_holds_exactly_its_addresses() {
    for (network, inside, outside) in [
        ("192.0.2.0/24", "192.0.2.255", "198.51.100.0"),
        ("192.0.2.0/25", "192.0.2.127", "192.0.2.128"),
        ("10.0.0.0/8", "10.255.255.255", "192.0.2.0"),
        ("192.0.2.7", "192.0.2.7", "192.0.2.6"),
        ("192.0.2.6/31", "192.0.2.7", "192.0.2.5"),
        // A server that listens on IPv6 sees an IPv4 client like this.
        ("192.0.2.0/24", "::ffff:192.0.2.1", "::ffff:198.51.100.1"),
        ("192.0.2.0/25", "::ffff:192.0.2.127", "::ffff:192.0.2.128"),
        ("2001:db8::/48", "2001:db8:0:ffff::1", "2001:db8:1::1"),
        ("2001:db8::1", "2001:db8::1", "2001:db8::2"),
        // The same bits in another family are another address.
        ("192.0.2.0/32", "192.0.2.0", "c000:200::"),
        ("c000:200::/32", "c000:200::", "192.0.2.0"),
    ] {
        let parsed: Network = network.parse().unwrap();
        assert!(parsed.contains(address(inside)), "{network} {inside}");
        assert!(!parsed.contains(address(outside)), "{network} {outside}");
        assert_eq!(parsed.to_string().parse(), Ok(parsed));
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(serde_json::from_str::<Network>(&json).unwrap(), parsed);
    }
    for (text, error) in [
        ("", PlaceError::NotANetwork),
        ("acme", PlaceError::NotANetwork),
        ("203.0.113.0/", PlaceError::NotANetwork),
        ("203.0.113.0/+24", PlaceError::NotANetwork),
        ("203.0.113.0/33", PlaceError::NotANetwork),
        ("203.0.113.0/999", PlaceError::NotANetwork),
        ("2001:db8::/129", PlaceError::NotANetwork),
        ("::ffff:203.0.113.0/120", PlaceError::NotANetwork),
        ("203.0.113.5/24", PlaceError::BitsAfterMask),
        ("0.0.0.0/0", PlaceError::TooWide(8)),
        ("::/0", PlaceError::TooWide(32)),
    ] {
        assert_eq!(text.parse::<Network>(), Err(error), "{text}");
    }
}

#[test]
fn an_unknown_address_is_never_a_trusted_place() {
    let places = TrustedPlaces {
        networks: vec!["203.0.113.0/24".parse().unwrap()],
        rule: TrustedPlaceRule::Either,
    };
    let here = Some(address("203.0.113.9"));
    let away = Some(address("198.51.100.1"));
    for (from, computer, expected) in [
        (here, false, Whereabouts::Trusted),
        (away, true, Whereabouts::Trusted),
        (away, false, Whereabouts::Elsewhere),
        (None, false, Whereabouts::Elsewhere),
    ] {
        let found = places.locate(from, computer);
        assert_eq!(found, expected, "{from:?} {computer}");
        assert!(found.lets_in(false));
        assert_eq!(found.lets_in(true), expected == Whereabouts::Trusted);
        // Nobody saves a list that leaves them outside.
        let saved = places.check_saving(from, computer);
        let locked_out = Err(PlaceError::LocksOutTheAuthor);
        assert_eq!(saved.is_ok(), expected == Whereabouts::Trusted);
        assert!(saved.is_ok() || saved == locked_out);
    }
    // An office: the managers come in only from a trusted computer in the network of the workspace.
    let both = TrustedPlaces {
        rule: TrustedPlaceRule::Both,
        ..places
    };
    for (from, computer, is_trusted) in [
        (here, true, true),
        (here, false, false),
        (away, true, false),
        (None, true, false),
    ] {
        let found = both.locate(from, computer) == Whereabouts::Trusted;
        assert_eq!(found, is_trusted, "{from:?} {computer}");
        assert_eq!(both.check_saving(from, computer).is_ok(), is_trusted);
    }
    let nothing = TrustedPlaces::default().check_saving(here, false);
    assert_eq!(nothing, Err(PlaceError::LocksOutTheAuthor));
}
