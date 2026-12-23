//! Who may merge, and what the refused one learns.

use chrono::Duration;
use oxi_auth_core::merge::{
    Authority, FreshProof, KeepReason, MembershipState, RefusalAnswer, RefusalCause, SignIn,
    Strength, suggest_kept,
};
use oxi_auth_core::rights::{self, PersonStatus};

use super::deal::{By, Desk, draft, draft_as, merge, proofs, themself, undo_plan, why};
use super::merging::two;
use super::world::{ADMIN, Id, ORGS, OWNER, SPARE, World, uuid};

const ANNA: u128 = 1;
const OLD: u128 = 2;
const CHIEF: u128 = 7;

const PASSWORD: SignIn = SignIn {
    one_step: true,
    two_steps: false,
    passkey: false,
};
const TWO_STEPS: SignIn = SignIn {
    one_step: false,
    two_steps: true,
    passkey: false,
};
const PASSKEY: SignIn = SignIn {
    one_step: false,
    two_steps: false,
    passkey: true,
};
const NOTHING: SignIn = SignIn {
    one_step: false,
    two_steps: false,
    passkey: false,
};

fn signed(kept: SignIn, gone: SignIn) -> World {
    let mut world = two();
    for (person, sign_in) in [(ANNA, kept), (OLD, gone)] {
        world
            .rows
            .people
            .get_mut(&person)
            .expect("a person")
            .sign_in = sign_in;
        world.join(person, 100);
    }
    world
}

#[test]
fn the_record_that_stays_is_not_easier_to_enter() {
    let password_beside_passkey = SignIn {
        one_step: true,
        ..PASSKEY
    };
    for (kept, gone, fine) in [
        (PASSWORD, PASSWORD, true),
        (TWO_STEPS, PASSWORD, true),
        (PASSWORD, TWO_STEPS, false),
        (PASSWORD, PASSKEY, false),
        (PASSKEY, TWO_STEPS, true),
        (TWO_STEPS, PASSKEY, true),
        // A passkey does not help while the password alone opens the record.
        (password_beside_passkey, TWO_STEPS, false),
        (NOTHING, PASSWORD, false),
        (PASSWORD, NOTHING, true),
        (NOTHING, NOTHING, true),
    ] {
        let world = signed(kept, gone);
        let answer = draft(&world, ANNA, OLD, &By::Admin(ADMIN));
        assert_eq!(answer.is_ok(), fine, "{kept:?} and {gone:?}");
        if let Err(refusal) = answer {
            assert_eq!(refusal.for_caller(), RefusalAnswer::SwapOrStrengthenSignIn);
            draft(&world, OLD, ANNA, &By::Admin(ADMIN)).expect("the other way round");
            let hint = suggest_kept(&world.record(ANNA), &world.record(OLD));
            assert_eq!(hint, (uuid(OLD), KeepReason::StrongerSignIn));
        }
    }
}

#[test]
fn an_open_entrance_does_not_bypass_a_passkey() {
    for (kept, fine) in [(PASSKEY, false), (TWO_STEPS, true), (PASSWORD, true)] {
        let mut world = signed(kept, PASSWORD);
        let google = world.email(OLD);
        let answer = draft(&world, ANNA, OLD, &By::Themself { keep: vec![google] });
        assert_eq!(answer.is_ok(), fine, "{kept:?}");
        if let Err(refusal) = answer {
            let entrance = uuid(google);
            assert_eq!(
                *refusal.for_journal(),
                RefusalCause::EntranceWeakens { entrance }
            );
        }
        draft(&world, ANNA, OLD, &themself()).expect("closed, it weakens nothing");
    }
}

#[test]
fn both_records_are_proven_completely() {
    let world = signed(TWO_STEPS, TWO_STEPS);
    let ask = |proofs: &[FreshProof]| {
        let authority = Authority::Themself {
            proofs,
            keep_entrances: &[],
        };
        why(draft_as(&world, ANNA, OLD, authority))
    };
    let both = proofs(&world, &[ANNA, OLD]);
    let (anna, old) = (uuid(ANNA), uuid(OLD));
    assert_eq!(ask(&[]), RefusalCause::ProofMissing { record: anna });
    assert_eq!(ask(&both[..1]), RefusalCause::ProofMissing { record: old });
    // The mailbox alone is not enough where the second step is on.
    let mailbox = FreshProof {
        strength: Strength::OneStep,
        ..both[1].clone()
    };
    assert_eq!(
        ask(&[both[0].clone(), mailbox]),
        RefusalCause::ProofTooWeak { record: old }
    );
}

/// The old mailbox was confirmed years ago. The person signs in with Google now, so only Google
/// may stay an entrance.
#[test]
fn an_address_confirmed_long_ago_does_not_stay_an_entrance() {
    let mut world = signed(PASSWORD, PASSWORD);
    let (google, mailbox) = (world.email(OLD), world.email(OLD));
    let mut proofs = proofs(&world, &[ANNA, OLD]);
    proofs[1].entrances = vec![uuid(google)];
    let ask = |keep: &[Id]| {
        let keep: Vec<_> = keep.iter().map(|id| uuid(*id)).collect();
        let authority = Authority::Themself {
            proofs: &proofs,
            keep_entrances: &keep,
        };
        draft_as(&world, ANNA, OLD, authority)
    };
    ask(&[google]).expect("proven right now");
    let entrance = uuid(mailbox);
    for keep in [&[mailbox][..], &[google, mailbox][..]] {
        assert_eq!(why(ask(keep)), RefusalCause::EntranceNotProven { entrance });
    }
}

#[test]
fn an_administrator_is_not_weaker_than_either_record() {
    for strong in [ANNA, OLD] {
        let mut world = two();
        world.person(CHIEF);
        let chief = world.join(CHIEF, 100);
        world.give(chief, 51, 100);
        for person in [ANNA, OLD] {
            let member = world.join(person, 100);
            world.give(member, if person == strong { 52 } else { 51 }, 101);
        }
        let refusal = draft(&world, ANNA, OLD, &By::Admin(CHIEF)).expect_err("a stronger one");
        assert_eq!(refusal.for_caller(), RefusalAnswer::RightsMissing);
        let RefusalCause::Rights { refusal, .. } = refusal.for_journal() else {
            panic!("{refusal:?}");
        };
        assert!(matches!(refusal, rights::Refusal::Exceeds { .. }));
        world.give(chief, 52, 101);
        merge(&mut world, ANNA, OLD, &By::Admin(CHIEF)).expect("strong enough");
    }
}

#[test]
fn only_an_owner_merges_an_owner_and_the_last_one_stays() {
    let mut world = two();
    world.person(CHIEF);
    let chief = world.join(CHIEF, 100);
    world.give(chief, 54, 100);
    world.give(chief, 53, 100);
    let (kept, _) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.give(kept, OWNER, 100);
    assert_eq!(
        why(draft(&world, ANNA, OLD, &By::Admin(CHIEF))),
        RefusalCause::Rights {
            organization: uuid(100),
            refusal: rights::Refusal::OnlyOwner
        }
    );
    world.give(chief, OWNER, 100);
    draft(&world, ANNA, OLD, &By::Admin(CHIEF)).expect("an owner merges an owner");
}

/// A merge with a blocked record blocks the owner, and somebody has to be left.
#[test]
fn a_merge_does_not_take_away_the_last_owner() {
    let mut world = two();
    let (kept, _) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.give(kept, OWNER, 100);
    world.status(OLD, PersonStatus::Blocked);
    draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("the administrator is an owner too");
    let until = world.clock() + Duration::days(5);
    for role in world.rows.roles.values_mut() {
        if role.member != kept {
            role.term.expires_at = Some(until);
        }
    }
    assert_eq!(
        why(draft(&world, ANNA, OLD, &By::Admin(ADMIN))),
        RefusalCause::Rights {
            organization: uuid(100),
            refusal: rights::Refusal::LastOwner
        }
    );
}

#[test]
fn nobody_learns_about_other_organizations() {
    let mut world = two();
    world.person(CHIEF);
    let chief = world.join(CHIEF, 100);
    world.give(chief, OWNER, 100);
    for person in [ANNA, OLD] {
        world.join(person, 100);
    }
    draft(&world, ANNA, OLD, &By::Admin(CHIEF)).expect("everything is here");
    for state in [MembershipState::Active, MembershipState::Ended] {
        let mut world = world.clone();
        let elsewhere = world.join(OLD, 200);
        world.state(elsewhere, state);
        let refusal = draft(&world, ANNA, OLD, &By::Admin(CHIEF)).expect_err("also elsewhere");
        assert_eq!(refusal.for_caller(), RefusalAnswer::RightsMissing);
        let answer = serde_json::to_string(&refusal.for_caller()).expect("text");
        assert_eq!(answer, r#""rights_missing""#);
    }
    // Neither the second step nor the state of a record is told to somebody without rights.
    world.join(OLD, 200);
    world.rows.people.get_mut(&OLD).expect("a person").sign_in = TWO_STEPS;
    let refusal = draft(&world, ANNA, OLD, &By::Admin(CHIEF)).expect_err("also elsewhere");
    assert_eq!(refusal.for_caller(), RefusalAnswer::RightsMissing);
}

#[test]
fn people_who_are_nowhere_have_no_administrator() {
    let mut world = two();
    world.join(ANNA, 100);
    let outside = RefusalCause::OutsideAdministration { record: uuid(OLD) };
    assert_eq!(why(draft(&world, ANNA, OLD, &By::Admin(ADMIN))), outside);
    let once = world.join(OLD, 100);
    world.state(once, MembershipState::Ended);
    assert_eq!(why(draft(&world, ANNA, OLD, &By::Admin(ADMIN))), outside);
    world.state(once, MembershipState::Suspended);
    draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("a suspended one is managed");
}

#[test]
fn an_administrator_does_not_merge_themself_without_proofs() {
    let mut world = two();
    world.join(OLD, 100);
    for (kept, gone) in [(ADMIN, OLD), (OLD, ADMIN)] {
        assert_eq!(
            why(draft(&world, kept, gone, &By::Admin(ADMIN))),
            RefusalCause::OwnRecord
        );
    }
    draft(&world, ADMIN, OLD, &themself()).expect("with both sign-ins");
    // Rights of another person do not work for organizations that were not given.
    let desk = Desk::new(&world, SPARE, &ORGS[1..]);
    let rights = desk.rights();
    let authority = Authority::Administrator {
        person: uuid(SPARE),
        organizations: &rights,
    };
    assert_eq!(
        why(draft_as(&world, OLD, ADMIN, authority)),
        RefusalCause::NoRightsIn {
            organization: uuid(100)
        }
    );
}

#[test]
fn a_suspended_shared_membership_needs_an_administrator() {
    for suspended in [ANNA, OLD] {
        let mut world = two();
        for person in [ANNA, OLD] {
            let member = world.join(person, 100);
            if person == suspended {
                world.state(member, MembershipState::Suspended);
            }
        }
        assert_eq!(
            why(draft(&world, ANNA, OLD, &themself())),
            RefusalCause::AdministratorNeeded
        );
        draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("by an administrator");
    }
}

#[test]
fn a_merge_by_an_administrator_is_not_undone_by_the_person() {
    let mut world = two();
    for person in [ANNA, OLD] {
        world.join(person, 100);
    }
    merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
    assert_eq!(
        why(undo_plan(&world, 0, &themself())),
        RefusalCause::AdministratorNeeded
    );
    undo_plan(&world, 0, &By::Admin(SPARE)).expect("another administrator may");

    let mut world = two();
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    undo_plan(&world, 0, &themself()).expect("their own merge");
}

#[test]
fn the_hint_does_not_depend_on_the_order() {
    let mut world = two();
    let hint = |world: &World| {
        let (one, other) = (world.record(ANNA), world.record(OLD));
        let hint = suggest_kept(&one, &other);
        assert_eq!(hint, suggest_kept(&other, &one));
        (hint.0.as_u128(), hint.1)
    };
    assert_eq!(hint(&world), (ANNA, KeepReason::Older));
    world.join(OLD, 100);
    assert_eq!(hint(&world), (OLD, KeepReason::MoreMemberships));
    world.email(ANNA);
    assert_eq!(hint(&world), (ANNA, KeepReason::MoreEntrances));
}
