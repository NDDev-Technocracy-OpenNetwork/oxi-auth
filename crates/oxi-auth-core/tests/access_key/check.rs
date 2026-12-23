use chrono::Duration;
use oxi_auth_core::access_key::{
    Alarm, Caller, Door, Holder, HolderStatus, KeyAnswer, KeyRefusalCause, Purpose, check_key,
};

use super::world::{HOLDERS, SERVICE, at, issue, shown, stored};

const STATUSES: [HolderStatus; 3] = [
    HolderStatus::Active,
    HolderStatus::Disabled,
    HolderStatus::Unrecognized,
];

/// Every combination of the door, the key and its state, against the rule in plain words.
#[test]
fn key_opens_exactly_one_door_and_only_while_it_works() {
    let mut opened = 0;
    for holder in HOLDERS {
        let issued = issue(holder);
        let stranger = issue(holder);
        for door in [Door::Public, Door::Operator] {
            for status in STATUSES {
                for revoked in [None, Some(at(5))] {
                    for expires in [None, Some(at(10)), Some(at(11))] {
                        for right_secret in [true, false] {
                            let mut row = stored(&issued);
                            row.holder_status = status;
                            row.row.revoked_at = revoked;
                            row.row.expires_at = expires;
                            if !right_secret {
                                row.digest = stranger.key.digest;
                            }
                            let answer = check_key(&shown(&issued), Some(&row), door, at(10));

                            let is_operator = holder == Holder::Operator;
                            let right_door = is_operator == (door == Door::Operator);
                            let works = right_secret
                                && right_door
                                && status == HolderStatus::Active
                                && revoked.is_none()
                                && expires != Some(at(10));
                            assert_eq!(answer.is_ok(), works, "{holder:?} {door:?} {row:?}");
                            opened += usize::from(works);
                            if let Err(refusal) = answer {
                                assert_eq!(refusal.for_caller(), KeyAnswer::InvalidApiKey);
                                let leaked = right_secret && is_operator && door == Door::Public;
                                assert_eq!(refusal.alarm().is_some(), leaked);
                            }
                        }
                    }
                }
            }
        }
    }
    // Three holders, each at its own door, without an end or with one a second later.
    assert_eq!(opened, 3 * 2);
}

#[test]
fn journal_learns_the_reason_and_the_caller_does_not() {
    let issued = issue(SERVICE);
    let key = issued.row.id;
    let ask = |change: &dyn Fn(&mut oxi_auth_core::access_key::StoredKey)| {
        let mut row = stored(&issued);
        change(&mut row);
        let answer = check_key(&shown(&issued), Some(&row), Door::Public, at(10));
        answer.expect_err("refused").for_journal()
    };
    assert_eq!(
        ask(&|row| row.row.revoked_at = Some(at(9))),
        KeyRefusalCause::Revoked { key }
    );
    assert_eq!(
        ask(&|row| row.row.expires_at = Some(at(10))),
        KeyRefusalCause::Expired { key }
    );
    assert_eq!(
        ask(&|row| row.holder_status = HolderStatus::Disabled),
        KeyRefusalCause::HolderDisabled { key }
    );
    assert_eq!(
        ask(&|row| row.digest = issue(SERVICE).key.digest),
        KeyRefusalCause::WrongSecret { key }
    );
    let nobody = check_key(&shown(&issued), None, Door::Public, at(10));
    assert_eq!(
        nobody.expect_err("refused").for_journal(),
        KeyRefusalCause::UnknownKey
    );
}

#[test]
fn row_of_another_key_never_answers() {
    let (mine, other) = (issue(SERVICE), issue(SERVICE));
    let answer = check_key(&shown(&mine), Some(&stored(&other)), Door::Public, at(1));
    assert_eq!(
        answer.expect_err("refused").for_journal(),
        KeyRefusalCause::UnknownKey
    );
}

#[test]
fn key_of_operator_at_the_ordinary_address_looks_wrong_and_raises_an_alarm() {
    let issued = issue(Holder::Operator);
    assert_eq!(shown(&issued).purpose(), Purpose::Operator);
    let key = issued.row.id;
    let alarm = Some(Alarm::OperatorKeyOutside { key });

    let real = check_key(&shown(&issued), Some(&stored(&issued)), Door::Public, at(1))
        .expect_err("refused");
    let invented = check_key(&shown(&issued), None, Door::Public, at(1)).expect_err("refused");
    assert_eq!(real.for_caller(), invented.for_caller());
    assert_eq!((real.alarm(), invented.alarm()), (alarm, None));

    // Its text has leaked even if it does not work any more.
    let mut over = stored(&issued);
    over.row.revoked_at = Some(at(0));
    let over = check_key(&shown(&issued), Some(&over), Door::Public, at(1));
    assert_eq!(over.expect_err("refused").alarm(), alarm);
}

#[test]
fn last_use_is_written_once_a_minute() {
    let issued = issue(SERVICE);
    let mut row = stored(&issued);
    let mut written = vec![];
    for second in 0..600 {
        let admitted = check_key(&shown(&issued), Some(&row), Door::Public, at(second)).unwrap();
        assert!(matches!(admitted.caller, Caller::Service { .. }));
        if let Some(used_at) = admitted.used_at {
            written.push(used_at);
            row.row.last_used_at = Some(used_at);
        }
    }
    assert_eq!(written.len(), 10);
    assert!(
        written
            .windows(2)
            .all(|pair| pair[1] - pair[0] == Duration::minutes(1))
    );
}
