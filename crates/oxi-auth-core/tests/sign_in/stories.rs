//! What the owner of a project was promised, told as it happens.

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::sign_in::{
    Confirmation, Confirmed, ConfirmingStep, Decision, FirstStep, ImportantAction, Proof, Proofs,
    Remembered, SecondStep, SetUp, SignInAttempt, SignInRules, Ways, Whereabouts, confirm, decide,
};

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

const READER: Ways = Ways {
    password: true,
    email: true,
    phone: false,
    external: false,
    totp: false,
    passkey: false,
    screen_pin: false,
    second_step_required: false,
    only_from_trusted: false,
};
const STAFF: Ways = Ways {
    second_step_required: true,
    ..READER
};

fn enter(ways: Ways, proofs: &Proofs, device: Option<Remembered>) -> Decision {
    let attempt = SignInAttempt {
        ways,
        proofs,
        from: Whereabouts::Elsewhere,
        device,
        now: now(),
    };
    decide(&attempt, &SignInRules::default())
}

fn external() -> Proof {
    Proof::External("google".to_owned())
}

#[test]
fn a_reader_comes_in_with_a_code_or_with_a_password() {
    for proof in [Proof::EmailCode, Proof::Password, external()] {
        let decision = enter(READER, &Proofs::of(proof), None);
        assert_eq!(decision, Decision::Enter(SecondStep::NotNeeded));
    }
}

#[test]
fn staff_need_a_password_and_a_letter_in_any_order() {
    let password = Proofs::of(Proof::Password);
    let decision = enter(STAFF, &password, None);
    assert_eq!(decision, Decision::Prove(vec![Proof::EmailCode]));
    let letter = Proofs::of(Proof::EmailCode);
    let decision = enter(STAFF, &letter, None);
    assert_eq!(decision, Decision::Prove(vec![Proof::Password]));
    let both = letter.and(Proof::Password);
    let decision = enter(STAFF, &both, None);
    assert_eq!(decision, Decision::Enter(SecondStep::Proved));
}

/// The mailbox often belongs to the account at the provider.
#[test]
fn a_letter_after_an_external_account_is_not_a_second_step() {
    let google = Proofs::of(external());
    let staff = Ways {
        external: true,
        ..STAFF
    };
    let decision = enter(staff, &google, None);
    assert_eq!(decision, Decision::Prove(vec![Proof::Password]));
    let decision = enter(staff, &google.and(Proof::EmailCode), None);
    assert_eq!(decision, Decision::Prove(vec![Proof::Password]));
}

/// The owner of a stolen mailbox must not get past the application, nor replace a password.
#[test]
fn a_stolen_mailbox_opens_no_account_of_the_staff() {
    let letter = Proofs::of(Proof::EmailCode);
    let with_application = Ways {
        totp: true,
        ..STAFF
    };
    let codes = vec![Proof::Totp, Proof::RecoveryCode];
    let decision = enter(with_application, &letter, None);
    assert_eq!(decision, Decision::Prove(codes.clone()));
    let password = Proofs::of(Proof::Password).and(Proof::EmailCode);
    assert_eq!(
        enter(with_application, &password, None),
        Decision::Prove(codes)
    );

    let without_password = Ways {
        password: false,
        ..STAFF
    };
    let additions = vec![SetUp::Password, SetUp::Totp, SetUp::Passkey];
    assert_eq!(
        enter(without_password, &letter, None),
        Decision::SetUp(additions)
    );
}

#[test]
fn a_device_remembers_a_second_step_for_thirty_days_and_not_for_important_actions() {
    let password = Proofs::of(Proof::Password);
    let device = |days, strong| {
        Some(Remembered {
            at: now() - Duration::days(days),
            strong,
        })
    };
    let remembered = Decision::Enter(SecondStep::Remembered);
    assert_eq!(enter(STAFF, &password, device(29, false)), remembered);
    let decision = enter(STAFF, &password, device(30, false));
    assert_eq!(decision, Decision::Prove(vec![Proof::EmailCode]));
    // A letter from last week does not stand in for the application added yesterday.
    let with_application = Ways {
        totp: true,
        ..STAFF
    };
    let decision = enter(with_application, &password, device(7, false));
    assert!(matches!(decision, Decision::Prove(_)), "{decision:?}");

    let last = Confirmation {
        proofs: &password,
        at: now(),
    };
    let answer = confirm(
        ImportantAction::OwnAccess,
        STAFF,
        &SignInRules::default(),
        last,
        now(),
    );
    assert_eq!(answer, Confirmed::Prove(vec![Proof::EmailCode]));
}

/// The refusal comes before the second step: nobody gets a letter for nothing.
#[test]
fn whoever_works_only_from_a_trusted_place_is_refused_elsewhere() {
    let ways = Ways {
        only_from_trusted: true,
        ..STAFF
    };
    let proofs = Proofs::of(Proof::Password);
    assert_eq!(enter(ways, &proofs, None), Decision::NotFromHere);
    let everything = proofs.and(Proof::EmailCode).and(Proof::Passkey);
    assert_eq!(enter(ways, &everything, None), Decision::NotFromHere);
}

/// Somebody added a passkey to their phone and comes from a kiosk computer.
#[test]
fn a_passkey_added_for_convenience_does_not_lock_a_reader_out() {
    let reader = Ways {
        passkey: true,
        ..READER
    };
    let password = Proofs::of(Proof::Password);
    let decision = enter(reader, &password, None);
    assert_eq!(decision, Decision::Enter(SecondStep::NotNeeded));
    // What matters still needs the passkey.
    let last = Confirmation {
        proofs: &password,
        at: now(),
    };
    let answer = confirm(
        ImportantAction::OfProject,
        reader,
        &SignInRules::default(),
        last,
        now(),
    );
    assert_eq!(answer, Confirmed::Prove(vec![Proof::Passkey]));
}

/// In some projects staff type their PIN before something dangerous. It must not become the key to the
/// password and to everything after it.
#[test]
fn a_pin_confirms_what_the_project_says_and_nothing_about_the_account() {
    let rules = SignInRules {
        confirm_with: Some(vec![ConfirmingStep::ScreenPin]),
        remember_days: None,
        ..SignInRules::default()
    };
    rules.validate().unwrap();
    let staff = Ways {
        screen_pin: true,
        ..STAFF
    };
    let last = Confirmation {
        proofs: &Proofs::of(Proof::ScreenPin),
        at: now(),
    };
    let answer = confirm(ImportantAction::OfProject, staff, &rules, last, now());
    assert_eq!(answer, Confirmed::Yes);
    let answer = confirm(ImportantAction::OwnAccess, staff, &rules, last, now());
    assert_eq!(answer, Confirmed::Prove(vec![Proof::EmailCode]));
    // Somebody without a PIN is not stuck: what they have is asked for.
    let answer = confirm(ImportantAction::OfProject, STAFF, &rules, last, now());
    assert_eq!(answer, Confirmed::Prove(vec![Proof::EmailCode]));
}

/// "Turned off" means refused, whatever the person has and whatever they send.
#[test]
fn a_way_that_is_turned_off_does_not_work_at_all() {
    let rules = SignInRules {
        ways: vec![FirstStep::EmailCode],
        ..SignInRules::default()
    };
    rules.validate().unwrap();
    let everything = Ways {
        external: true,
        passkey: true,
        ..STAFF
    };
    let decide_with = |proofs: Proofs| {
        let attempt = SignInAttempt {
            ways: everything,
            proofs: &proofs,
            from: Whereabouts::Elsewhere,
            device: None,
            now: now(),
        };
        decide(&attempt, &rules)
    };
    for off in [Proof::Password, Proof::Passkey, external()] {
        assert!(!rules.starts_with(&off));
        assert_eq!(decide_with(Proofs::of(off)), Decision::NothingProved);
    }
    // Neither do they complete what a letter has started.
    let together = Proofs::of(Proof::EmailCode)
        .and(Proof::Password)
        .and(Proof::Passkey);
    assert_eq!(decide_with(together), Decision::SetUp(vec![SetUp::Totp]));
}

/// In some projects a reader types the PIN and gets another address. Nothing else follows from it.
#[test]
fn a_pin_changes_an_address_only_where_the_project_wants_it() {
    let reader = Ways {
        screen_pin: true,
        ..READER
    };
    let last = Confirmation {
        proofs: &Proofs::of(Proof::ScreenPin),
        at: now(),
    };
    let wants = SignInRules {
        address_change_by_pin: true,
        ..SignInRules::default()
    };
    let ask = |action, rules: &SignInRules| confirm(action, reader, rules, last, now());
    assert_eq!(ask(ImportantAction::OwnAddress, &wants), Confirmed::Yes);
    for (action, rules) in [
        (ImportantAction::OwnAccess, &wants),
        (ImportantAction::OwnAddress, &SignInRules::default()),
    ] {
        let first_step = vec![Proof::Password, Proof::EmailCode];
        assert_eq!(ask(action, rules), Confirmed::Prove(first_step));
    }
}

/// Whoever has seen a member card knows its number.
#[test]
fn a_number_on_a_card_is_a_name_and_not_a_proof() {
    let rules = SignInRules {
        ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
        ..SignInRules::default()
    };
    rules.validate().unwrap();
    assert!(rules.is_open(FirstStep::Own));
    let card = Proof::Own("ticket".to_owned());
    assert!(!rules.starts_with(&card));
    let decide_with = |ways, proofs: &Proofs| {
        let attempt = SignInAttempt {
            ways,
            proofs,
            from: Whereabouts::Elsewhere,
            device: None,
            now: now(),
        };
        decide(&attempt, &rules)
    };
    for ways in [READER, STAFF] {
        let alone = Proofs::of(card.clone());
        assert_eq!(decide_with(ways, &alone), Decision::NothingProved);
        for proof in [Proof::EmailCode, Proof::Password, Proof::Totp] {
            let without = Proofs::of(proof);
            let with = without.clone().and(card.clone());
            assert_eq!(decide_with(ways, &with), decide_with(ways, &without));
        }
    }
    let letter = Proofs::of(card).and(Proof::EmailCode);
    let decision = decide_with(STAFF, &letter);
    assert_eq!(decision, Decision::Prove(vec![Proof::Password]));
}

/// A phone code is off by default; when enabled it starts a sign-in, respects trusted places, and
/// never acts as a second step or weakens 2FA.
#[test]
fn phone_code_starts_sign_in_when_open_and_never_weakens_second_step() {
    let reader = Ways {
        phone: true,
        ..READER
    };
    let phone = Proofs::of(Proof::PhoneCode);

    // Off in `SignInRules::default()`: refused as `NothingProved`.
    assert_eq!(enter(reader, &phone, None), Decision::NothingProved);

    let mut rules = SignInRules::default();
    rules.ways.push(FirstStep::PhoneCode);
    rules.validate().unwrap();
    let decide_with = |ways, proofs: &Proofs, from| {
        let attempt = SignInAttempt {
            ways,
            proofs,
            from,
            device: None,
            now: now(),
        };
        decide(&attempt, &rules)
    };

    // Ordinary reader signs in directly; trusted-place requirement is checked before entry.
    assert_eq!(
        decide_with(reader, &phone, Whereabouts::Elsewhere),
        Decision::Enter(SecondStep::NotNeeded)
    );
    let trusted_reader = Ways {
        only_from_trusted: true,
        ..reader
    };
    assert_eq!(
        decide_with(trusted_reader, &phone, Whereabouts::Elsewhere),
        Decision::NotFromHere
    );
    assert_eq!(
        decide_with(trusted_reader, &phone, Whereabouts::Trusted),
        Decision::Enter(SecondStep::NotNeeded)
    );

    // Staff (`second_step_required = true`, no TOTP/passkey) CANNOT satisfy 2FA with phone_code +
    // password or phone_code + email_code even when `email_code_counts = true`: must enroll strong MFA.
    let staff = Ways {
        phone: true,
        ..STAFF
    };
    assert_eq!(
        decide_with(staff, &phone, Whereabouts::Elsewhere),
        Decision::SetUp(vec![SetUp::Totp, SetUp::Passkey])
    );
    assert_eq!(
        decide_with(
            staff,
            &phone.clone().and(Proof::Password),
            Whereabouts::Elsewhere
        ),
        Decision::Prove(vec![Proof::EmailCode])
    );
    assert_eq!(
        decide_with(
            staff,
            &phone.clone().and(Proof::EmailCode),
            Whereabouts::Elsewhere
        ),
        Decision::Prove(vec![Proof::Password])
    );

    // With TOTP enrolled, phone_code asks for TOTP/recovery code and completes only with it.
    let with_totp = Ways {
        totp: true,
        ..reader
    };
    assert_eq!(
        decide_with(with_totp, &phone, Whereabouts::Elsewhere),
        Decision::Prove(vec![Proof::Totp, Proof::RecoveryCode])
    );
    assert_eq!(
        decide_with(
            with_totp,
            &phone.clone().and(Proof::Password),
            Whereabouts::Elsewhere
        ),
        Decision::Prove(vec![Proof::Totp, Proof::RecoveryCode])
    );
    assert_eq!(
        decide_with(
            with_totp,
            &phone.clone().and(Proof::Totp),
            Whereabouts::Elsewhere
        ),
        Decision::Enter(SecondStep::Proved)
    );

    // Confirmation: a phone-only reader can confirm with their fresh phone_code, whereas staff
    // or a user with TOTP cannot confirm with phone_code alone.
    let phone_only = Ways {
        phone: true,
        ..Ways::default()
    };
    let last = Confirmation {
        proofs: &phone,
        at: now(),
    };
    assert_eq!(
        confirm(ImportantAction::OwnAccess, phone_only, &rules, last, now()),
        Confirmed::Yes
    );
    assert_ne!(
        confirm(ImportantAction::OwnAccess, staff, &rules, last, now()),
        Confirmed::Yes
    );
    assert_ne!(
        confirm(ImportantAction::OwnAccess, with_totp, &rules, last, now()),
        Confirmed::Yes
    );
}

#[test]
fn general_preset_admits_password_or_email_code_and_keeps_passkey_optional() {
    let rules = SignInRules::general();
    let decide_with = |ways, proofs: &Proofs| {
        let attempt = SignInAttempt {
            ways,
            proofs,
            from: Whereabouts::Elsewhere,
            device: None,
            now: now(),
        };
        decide(&attempt, &rules)
    };
    assert_eq!(
        decide_with(READER, &Proofs::of(Proof::Password)),
        Decision::Enter(SecondStep::NotNeeded)
    );
    assert_eq!(
        decide_with(READER, &Proofs::of(Proof::EmailCode)),
        Decision::Enter(SecondStep::NotNeeded)
    );
    let with_passkey = Ways {
        passkey: true,
        ..READER
    };
    assert_eq!(
        decide_with(with_passkey, &Proofs::of(Proof::Password)),
        Decision::Enter(SecondStep::NotNeeded)
    );
    assert_eq!(
        decide_with(with_passkey, &Proofs::of(Proof::Passkey)),
        Decision::Enter(SecondStep::Proved)
    );
}

#[test]
fn staff_admin_preset_requires_password_plus_email_code_even_without_membership_flag() {
    let rules = SignInRules::staff_admin();
    let decide_with = |ways, proofs: &Proofs, device| {
        let attempt = SignInAttempt {
            ways,
            proofs,
            from: Whereabouts::Elsewhere,
            device,
            now: now(),
        };
        decide(&attempt, &rules)
    };

    // Even when `membership.requires_second_factor` is false (`READER`), `staff_admin()` demands
    // password + email code and refuses bare email-code or external sign-in.
    assert_eq!(
        decide_with(READER, &Proofs::of(Proof::EmailCode), None),
        Decision::NothingProved
    );
    assert_eq!(
        decide_with(READER, &Proofs::of(external()), None),
        Decision::NothingProved
    );
    assert_eq!(
        decide_with(READER, &Proofs::of(Proof::Password), None),
        Decision::Prove(vec![Proof::EmailCode])
    );
    // Remembered device never skips the second step (`remember_days = None`).
    let remembered = Some(Remembered {
        at: now(),
        strong: false,
    });
    assert_eq!(
        decide_with(READER, &Proofs::of(Proof::Password), remembered),
        Decision::Prove(vec![Proof::EmailCode])
    );
    // Password + email code completes sign-in.
    assert_eq!(
        decide_with(
            READER,
            &Proofs::of(Proof::Password).and(Proof::EmailCode),
            None
        ),
        Decision::Enter(SecondStep::Proved)
    );

    // Optional strong upgrades (TOTP / Passkey) work cleanly and cannot be downgraded.
    let with_totp = Ways {
        totp: true,
        ..READER
    };
    assert_eq!(
        decide_with(
            with_totp,
            &Proofs::of(Proof::Password).and(Proof::EmailCode),
            remembered
        ),
        Decision::Prove(vec![Proof::Totp, Proof::RecoveryCode])
    );
    assert_eq!(
        decide_with(with_totp, &Proofs::of(Proof::Password), None),
        Decision::Prove(vec![Proof::Totp, Proof::RecoveryCode])
    );
    assert_eq!(
        decide_with(
            with_totp,
            &Proofs::of(Proof::Password).and(Proof::Totp),
            None
        ),
        Decision::Enter(SecondStep::Proved)
    );

    let with_passkey = Ways {
        passkey: true,
        ..READER
    };
    assert_eq!(
        decide_with(with_passkey, &Proofs::of(Proof::Passkey), None),
        Decision::Enter(SecondStep::Proved)
    );
    assert_eq!(
        decide_with(with_passkey, &Proofs::of(Proof::Password), None),
        Decision::Prove(vec![Proof::Passkey])
    );

    // Staff member with no verified email cannot bypass 2FA: must enroll TOTP or Passkey.
    let without_email = Ways {
        email: false,
        ..READER
    };
    assert_eq!(
        decide_with(without_email, &Proofs::of(Proof::Password), None),
        Decision::SetUp(vec![SetUp::Totp, SetUp::Passkey])
    );

    // Important actions under `staff_admin()` also require email code rather than bare password.
    let last = Confirmation {
        proofs: &Proofs::of(Proof::Password),
        at: now(),
    };
    assert_eq!(
        confirm(ImportantAction::OwnAccess, READER, &rules, last, now()),
        Confirmed::Prove(vec![Proof::EmailCode])
    );
}
