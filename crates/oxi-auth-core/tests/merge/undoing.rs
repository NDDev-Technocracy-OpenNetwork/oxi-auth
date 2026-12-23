//! The undo: the chain of three and later changes.

use chrono::Duration;
use oxi_auth_core::merge::{
    Change, Closing, MERGE_RECORD_FORMAT, MembershipState, MergedBy, RefusalAnswer, RefusalCause,
    ReplayUndoRequest, StayReason, Undo,
};
use oxi_auth_core::rights::{PersonStatus, Refusal};

use super::deal::{By, merge, themself, undo, undo_plan, why};
use super::merging::two;
use super::world::{ADMIN, Id, OWNER, Term, World, allowed, uuid};

const ANNA: Id = 1;
const OLD: Id = 2;
const THIRD: Id = 3;

fn admin() -> By {
    By::Admin(ADMIN)
}

/// Both in one organization, already merged by an administrator. Returns both memberships.
fn shared(prepare: impl FnOnce(&mut World, Id, Id)) -> (World, Id, Id) {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    prepare(&mut world, kept, gone);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    (world, kept, gone)
}

fn reasons(plan: &Undo) -> Vec<StayReason> {
    plan.stays().iter().map(|stayed| stayed.reason).collect()
}

#[test]
fn an_undo_returns_everything_as_it_was() {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.join(OLD, 200);
    world.give(kept, 51, 101);
    world.give(gone, 52, 101);
    world.deny(gone, "money.pay", 100);
    let (old_mail, _) = (world.email(OLD), world.email(ANNA));
    let before = world.rows.clone();
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    assert_ne!(world.rows, before);
    // the old address gives a hint, not a sign-in.
    assert!(world.rows.entrances[&old_mail].former);

    let plan = undo_plan(&world, 0, &themself()).expect("a plan");
    assert!(plan.stays().is_empty() && !plan.gone_cannot_sign_in());
    let separation = undo(&mut world, 0, &themself()).expect("an undo");
    assert_eq!(world.rows, before);
    for person in [ANNA, OLD] {
        let person = uuid(person);
        assert!(separation.closes.contains(&Closing::Sessions { person }));
        assert!(separation.closes.contains(&Closing::Codes { person }));
    }
    for org in [100, 200] {
        let work = Closing::Delegations {
            person: uuid(ANNA),
            organization: Some(uuid(org)),
        };
        assert!(separation.closes.contains(&work));
    }
    assert_eq!(
        why(undo_plan(&world, 0, &themself())),
        RefusalCause::AlreadyUndone
    );
    merge(&mut world, ANNA, OLD, &themself()).expect("they may be merged again");
}

#[test]
fn a_chain_of_three_is_undone_from_the_last() {
    let mut world = two();
    world.person(THIRD);
    let mail = world.email(OLD);
    let steps = [world.rows.clone()];
    merge(&mut world, ANNA, OLD, &themself()).expect("Old into Anna");
    let middle = world.rows.clone();
    let second = merge(&mut world, THIRD, ANNA, &themself()).expect("Anna into Third");
    // The oldest address leads straight to the last record.
    assert_eq!(world.rows.entrances[&mail].owner, THIRD);
    assert_eq!(second.record.absorbed, [uuid(ANNA), uuid(OLD)]);

    let refusal = undo_plan(&world, 0, &themself()).expect_err("not the last");
    let merge = second.record.id;
    assert_eq!(
        refusal.for_caller(),
        RefusalAnswer::UndoLaterMergeFirst { merge }
    );
    undo(&mut world, 1, &themself()).expect("the last one");
    assert_eq!(world.rows, middle);
    undo(&mut world, 0, &themself()).expect("now the first one");
    assert_eq!(world.rows, steps[0]);
}

#[test]
fn two_records_joined_into_one_are_undone_from_the_last_too() {
    let mut world = two();
    world.person(THIRD);
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let last = merge(&mut world, ANNA, THIRD, &themself()).expect("a merge");
    assert_eq!(
        why(undo_plan(&world, 0, &themself())),
        RefusalCause::LaterMerge {
            merge: last.record.id
        }
    );
}

#[test]
fn the_term_of_the_undo_is_exact() {
    let mut world = two();
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let until = world.merges[0].record.undo_until;
    world.now = until - Duration::microseconds(1);
    undo_plan(&world, 0, &themself()).expect("the last moment");
    world.now = until;
    let refusal = undo_plan(&world, 0, &themself()).expect_err("too late");
    assert_eq!(refusal.for_caller(), RefusalAnswer::UndoExpired);
}

#[test]
fn a_later_block_stays_on_both() {
    let (mut world, ..) = shared(|_, _, _| ());
    world.status(ANNA, PersonStatus::Blocked);
    undo(&mut world, 0, &admin()).expect("an undo");
    for person in [ANNA, OLD] {
        assert_eq!(world.rows.people[&person].status, PersonStatus::Blocked);
    }

    // A block that came with the merge goes back to the one who had it.
    let (mut world, ..) = shared(|world, _, _| world.status(OLD, PersonStatus::Blocked));
    assert_eq!(world.rows.people[&ANNA].status, PersonStatus::Blocked);
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(world.rows.people[&ANNA].status, PersonStatus::Active);
    assert_eq!(world.rows.people[&OLD].status, PersonStatus::Blocked);
}

/// The administrator unblocks the joined person and has to block them once more. It looks exactly
/// like the block of the merge.
#[test]
fn a_block_or_a_suspension_set_again_stays_on_both() {
    let (mut world, ..) = shared(|world, _, _| world.status(OLD, PersonStatus::Blocked));
    let merged = world.rows.people[&ANNA].status;
    for status in [PersonStatus::Active, PersonStatus::Blocked] {
        world.status(ANNA, status);
    }
    assert_eq!(world.rows.people[&ANNA].status, merged);
    undo(&mut world, 0, &admin()).expect("an undo");
    for person in [ANNA, OLD] {
        assert_eq!(world.rows.people[&person].status, PersonStatus::Blocked);
    }

    let (mut world, kept, gone) = shared(|world, _, gone| {
        world.state(gone, MembershipState::Suspended);
    });
    world.state(kept, MembershipState::Suspended);
    undo(&mut world, 0, &admin()).expect("an undo");
    for member in [kept, gone] {
        assert_eq!(
            world.rows.members[&member].state,
            MembershipState::Suspended
        );
    }
}

/// The undo of the last merge puts the status back with its moment. Otherwise the earlier merge
/// would take it for a block made later.
#[test]
fn an_undo_does_not_look_like_a_later_block() {
    let (mut world, ..) = shared(|world, _, _| world.status(OLD, PersonStatus::Blocked));
    world.person(THIRD);
    world.join(THIRD, 100);
    world.later(1);
    merge(&mut world, THIRD, ANNA, &admin()).expect("a merge");
    world.later(1);
    undo(&mut world, 1, &admin()).expect("the last one");
    undo(&mut world, 0, &admin()).expect("the first one");
    assert_eq!(world.rows.people[&ANNA].status, PersonStatus::Active);
    assert_eq!(world.rows.people[&OLD].status, PersonStatus::Blocked);
}

/// The merge brought Anna back to the organization. Somebody has suspended and opened her since, so
/// the membership is theirs to give, and it was given to a person with this deny.
#[test]
fn a_membership_opened_again_stays_and_keeps_the_deny() {
    let (mut world, kept, _) = shared(|world, kept, gone| {
        world.join(ANNA, 200);
        world.state(kept, MembershipState::Ended);
        world.deny(gone, "cases.view", 100);
    });
    world.state(kept, MembershipState::Suspended);
    world.state(kept, MembershipState::Active);
    let separation = undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(world.rows.members[&kept].state, MembershipState::Active);
    assert_eq!(separation.copies.len(), 1);
    world.give(kept, 51, 100);
    assert!(!allowed(&world, ANNA, 100, "cases.view"));
}

#[test]
fn a_blocked_person_does_not_undo_their_merge() {
    let mut world = two();
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    world.status(ANNA, PersonStatus::Blocked);
    assert_eq!(
        why(undo_plan(&world, 0, &themself())),
        RefusalCause::AdministratorNeeded
    );
}

#[test]
fn a_membership_closed_later_is_closed_at_both() {
    for later in [MembershipState::Suspended, MembershipState::Ended] {
        let (mut world, kept, gone) = shared(|world, _, _| {
            for person in [ANNA, OLD] {
                world.join(person, 200);
            }
        });
        world.state(kept, later);
        undo(&mut world, 0, &admin()).expect("an undo");
        assert_eq!(world.rows.members[&kept].state, later);
        assert_eq!(world.rows.members[&gone].state, later);
    }
}

#[test]
fn a_membership_that_ended_later_goes_back_ended() {
    let mut world = two();
    let member = world.join(OLD, 200);
    world.join(ANNA, 100);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    world.state(member, MembershipState::Ended);
    undo(&mut world, 0, &admin()).expect("an undo");
    let row = &world.rows.members[&member];
    assert_eq!((row.person, row.state), (OLD, MembershipState::Ended));
}

#[test]
fn a_later_deny_stays_on_both() {
    let (mut world, kept, _) = shared(|world, kept, gone| {
        world.give(kept, 52, 100);
        world.give(gone, 52, 100);
    });
    world.deny(kept, "cases.edit", 101);
    let separation = undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(separation.copies.len(), 1);
    for person in [ANNA, OLD] {
        assert!(!allowed(&world, person, 101, "cases.edit"));
        assert!(allowed(&world, person, 103, "cases.edit"));
    }
}

#[test]
fn a_prolonged_deny_counts_as_a_later_one() {
    for owner in [ANNA, OLD] {
        let mut row = 0;
        let (mut world, ..) = shared(|world, kept, gone| {
            world.give(kept, 52, 100);
            world.give(gone, 52, 100);
            let member = if owner == ANNA { kept } else { gone };
            row = world.deny(member, "cases.edit", 101);
            let until = world.now + Duration::days(2);
            world.rows.own.get_mut(&row).expect("a deny").term = Term {
                expires_at: Some(until),
                ..Term::default()
            };
        });
        let other = if owner == ANNA { OLD } else { ANNA };
        {
            // Untouched, it goes back to the one who had it.
            let mut world = world.clone();
            undo(&mut world, 0, &admin()).expect("an undo");
            assert!(!allowed(&world, owner, 101, "cases.edit"));
            assert!(allowed(&world, other, 101, "cases.edit"));
        }
        world.rows.own.get_mut(&row).expect("a deny").term = Term::default();
        undo(&mut world, 0, &admin()).expect("an undo");
        world.later(5);
        for person in [ANNA, OLD] {
            assert!(
                !allowed(&world, person, 101, "cases.edit"),
                "{owner} {person}"
            );
        }
    }
}

/// Otherwise a person would merge their records, get a role under the deny, undo the merge and use
/// the role without it.
#[test]
fn a_role_given_later_keeps_the_deny_it_was_given_with() {
    for prolonged in [false, true] {
        let mut old_role = 0;
        let (mut world, kept, _) = shared(|world, kept, gone| {
            world.deny(gone, "cases.edit", 101);
            let term = Term {
                expires_at: Some(world.clock() + Duration::days(2)),
                ..Term::default()
            };
            old_role = world.give_for(kept, 52, 100, term);
        });
        if prolonged {
            world.rows.roles.get_mut(&old_role).expect("a role").term = Term::default();
        } else {
            world.give(kept, 54, 100);
        }
        world.later(3);
        let separation = undo(&mut world, 0, &admin()).expect("an undo");
        assert_eq!(separation.copies.len(), 1);
        assert!(!allowed(&world, ANNA, 101, "cases.edit"));
        assert!(allowed(&world, ANNA, 103, "cases.edit"));
    }
}

#[test]
fn what_was_opened_later_keeps_the_deny_it_was_opened_with() {
    for person_was_closed in [false, true] {
        let (mut world, kept, _) = shared(|world, kept, gone| {
            world.give(kept, 53, 100);
            world.deny(gone, "staff.list", 100);
            if person_was_closed {
                world.status(ANNA, PersonStatus::Blocked);
            } else {
                world.state(kept, MembershipState::Suspended);
            }
        });
        if !person_was_closed {
            // Untouched, everything goes back: closed to one, the deny to the other.
            let mut world = world.clone();
            assert!(
                undo(&mut world, 0, &admin())
                    .expect("an undo")
                    .copies
                    .is_empty()
            );
        }
        world.status(ANNA, PersonStatus::Active);
        world.state(kept, MembershipState::Active);
        undo(&mut world, 0, &admin()).expect("an undo");
        assert!(!allowed(&world, ANNA, 100, "staff.list"));
    }
}

/// Two denies of the same, one from each record. Lifting one gave nothing while the other stood.
#[test]
fn a_deny_lifted_later_does_not_open_what_the_other_one_closed() {
    for shortened in [false, true] {
        let mut own = 0;
        let (mut world, ..) = shared(|world, kept, gone| {
            world.give(kept, 52, 100);
            own = world.deny(kept, "cases.edit", 101);
            world.deny(gone, "cases.edit", 101);
        });
        let now = Some(world.clock());
        let term = &mut world.rows.own.get_mut(&own).expect("a deny").term;
        if shortened {
            term.expires_at = now.map(|now| now + Duration::days(1));
        } else {
            term.revoked_at = now;
        }
        undo(&mut world, 0, &admin()).expect("an undo");
        world.later(2);
        assert!(!allowed(&world, ANNA, 101, "cases.edit"));
        assert!(allowed(&world, ANNA, 103, "cases.edit"));
    }
}

#[test]
fn a_lifted_deny_and_a_revoked_role_do_not_come_back() {
    let (mut world, kept, _) = shared(|world, kept, gone| {
        world.give(gone, 52, 100);
        world.deny(gone, "cases.edit", 101);
        world.give(kept, 51, 103);
    });
    let now = world.now;
    for row in world.rows.own.values_mut() {
        row.term.revoked_at = Some(now);
    }
    undo(&mut world, 0, &admin()).expect("an undo");
    assert!(allowed(&world, OLD, 101, "cases.edit"));

    let (mut world, ..) = shared(|world, _, gone| {
        world.give(gone, 52, 100);
    });
    for row in world.rows.roles.values_mut().filter(|row| row.role == 52) {
        row.term.revoked_at = Some(now);
    }
    undo(&mut world, 0, &admin()).expect("an undo");
    assert!(world.may(OLD).is_empty() && world.rows.members[&kept].person == ANNA);
}

#[test]
fn what_the_person_changed_later_stays_with_them() {
    let mut world = two();
    let (made_primary, given_away, deleted) =
        (world.email(OLD), world.email(OLD), world.email(OLD));
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let row = world.rows.entrances.get_mut(&made_primary).expect("a row");
    (row.former, row.primary) = (false, true);
    // Somebody else has confirmed the address: it is in nobody's rows of these two.
    world.person(THIRD);
    world
        .rows
        .entrances
        .get_mut(&given_away)
        .expect("a row")
        .owner = THIRD;
    world.rows.entrances.remove(&deleted);

    let plan = undo_plan(&world, 0, &themself()).expect("a plan");
    let mut why = reasons(&plan);
    why.sort_unstable();
    assert_eq!(
        why,
        [
            StayReason::NotHere,
            StayReason::NotHere,
            StayReason::ChangedLater
        ]
    );
    assert!(plan.gone_cannot_sign_in());
    let separation = undo(&mut world, 0, &themself()).expect("an undo");
    assert_eq!(separation.event.stayed.len(), 3);
    assert_eq!(world.rows.entrances[&made_primary].owner, ANNA);
    assert_eq!(world.rows.entrances[&given_away].owner, THIRD);
}

#[test]
fn a_deleted_role_is_named_and_not_returned() {
    let mut role = 0;
    let (mut world, ..) = shared(|world, _, gone| role = world.give(gone, 52, 100));
    world.rows.roles.remove(&role);
    let plan = undo_plan(&world, 0, &admin()).expect("a plan");
    assert_eq!(reasons(&plan), [StayReason::NotHere]);
    undo(&mut world, 0, &admin()).expect("an undo");
}

/// Anna had left the organization, the merge brought her back, and the undo ends it again.
#[test]
fn roles_given_later_are_closed_with_a_membership_that_ends_again() {
    let (mut world, kept, gone) = shared(|world, kept, gone| {
        world.join(ANNA, 200);
        world.state(kept, MembershipState::Ended);
        world.give(gone, 51, 100);
    });
    let role = world.give(kept, 52, 100);
    let deny = world.deny(kept, "money.pay", 100);
    let separation = undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(world.rows.members[&kept].state, MembershipState::Ended);
    assert_eq!(world.rows.members[&gone].state, MembershipState::Active);
    assert_eq!(separation.revokes.len(), 2);
    let at = Some(separation.event.separated_at);
    assert_eq!(world.rows.roles[&role].term.revoked_at, at);
    assert_eq!(world.rows.own[&deny].term.revoked_at, at);
    // The deny goes on where the person still is.
    assert_eq!(separation.copies.len(), 1);
    assert!(!allowed(&world, OLD, 100, "money.pay"));
    assert!(allowed(&world, OLD, 100, "cases.view"));
}

#[test]
fn an_erased_record_does_not_come_back() {
    for erased in [ANNA, OLD] {
        let (mut world, ..) = shared(|_, _, _| ());
        world.status(erased, PersonStatus::Erased);
        assert_eq!(
            why(undo_plan(&world, 0, &admin())),
            RefusalCause::RecordClosed {
                record: uuid(erased),
                status: PersonStatus::Erased
            }
        );
    }
}

/// The owner role goes back to a record that is blocked, and nobody else owns the organization.
#[test]
fn an_undo_does_not_take_away_the_last_owner() {
    let mut world = two();
    let (_, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.give(gone, OWNER, 100);
    world.status(OLD, PersonStatus::Blocked);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    world.status(ANNA, PersonStatus::Active);
    undo_plan(&world, 0, &admin()).expect("the administrator is an owner too");
    // The others own it only for a while, so Anna is the last permanent one.
    let until = world.clock() + Duration::days(5);
    for role in world.rows.roles.values_mut() {
        if role.role == OWNER && role.spot == 100 && role.member != gone {
            let kept = world.rows.members[&role.member].person == ANNA;
            role.term.expires_at = (!kept).then_some(until);
        }
    }
    let refusal = undo_plan(&world, 0, &admin()).expect_err("the last owner");
    assert_eq!(
        *refusal.for_journal(),
        RefusalCause::Rights {
            organization: uuid(100),
            refusal: Refusal::LastOwner
        }
    );
}

#[test]
fn a_weaker_administrator_does_not_undo() {
    const CHIEF: Id = 7;
    let (mut world, ..) = shared(|world, kept, gone| {
        world.give(kept, 52, 100);
        world.deny(gone, "cases.edit", 100);
    });
    world.person(CHIEF);
    let chief = world.join(CHIEF, 100);
    world.give(chief, 51, 100);
    // The undo would give Anna back what the chief does not have.
    let refusal = undo_plan(&world, 0, &By::Admin(CHIEF)).expect_err("too weak");
    assert_eq!(refusal.for_caller(), RefusalAnswer::RightsMissing);
    world.give(chief, 52, 100);
    undo_plan(&world, 0, &By::Admin(CHIEF)).expect("strong enough");
}

#[test]
fn replay_undo_ignores_expired_term_and_allows_leaving_kept() {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.join(OLD, 200);
    world.give(kept, 51, 101);
    world.give(gone, 52, 101);
    let old_mail = world.email(OLD);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");

    // Advance past the 30-day undo term AND mark Anna as `leaving`.
    world.now += Duration::days(45);
    world.status(ANNA, PersonStatus::Leaving);

    // Interactive undo refuses expired term.
    assert!(matches!(
        why(undo_plan(&world, 0, &admin())),
        RefusalCause::Expired { .. }
    ));

    // Erasure replay undo succeeds anyway and returns Old's email, membership,
    // roles, and active status while leaving Anna in `leaving`.
    let record = &world.merges[0].record;
    let separation = Undo::for_replay(&ReplayUndoRequest {
        record,
        kept: &world.record(ANNA),
        gone: &world.record(OLD),
        links: &world.links(),
        now: world.clock(),
    })
    .expect("replay undo succeeds after term expires and while kept is leaving");

    assert!(separation.changes.iter().any(|change| matches!(
        change,
        Change::Entrance { id, person, former, primary, .. }
            if *id == uuid(old_mail)
                && person.after == uuid(OLD)
                && !former.after
                && primary.after
    )));
    assert!(separation.changes.iter().any(|change| matches!(
        change,
        Change::PersonStatus { person, status, .. }
            if *person == uuid(OLD) && status.after == oxi_auth_core::merge::PersonState::Active
    )));
    assert!(!separation.changes.iter().any(|change| matches!(
        change,
        Change::PersonStatus { person, .. } if *person == uuid(ANNA)
    )));
}

#[test]
fn replay_undo_enforces_order_readability_and_closed_records() {
    let mut world = two();
    world.person(THIRD);
    world.email(THIRD);
    world.join(ANNA, 100);
    world.join(OLD, 100);
    world.join(THIRD, 100);
    merge(&mut world, ANNA, OLD, &admin()).expect("first merge");
    merge(&mut world, ANNA, THIRD, &admin()).expect("second merge");

    // Refuses undoing the earlier merge while the later merge is still live.
    let out_of_order = Undo::for_replay(&ReplayUndoRequest {
        record: &world.merges[0].record,
        kept: &world.record(ANNA),
        gone: &world.record(OLD),
        links: &world.links(),
        now: world.clock(),
    });
    assert_eq!(
        why(out_of_order),
        RefusalCause::LaterMerge {
            merge: world.merges[1].record.id
        }
    );

    // Refuses unreadable records from a newer release (`UpdateNeeded`).
    let mut bad_format = world.merges[1].record.clone();
    bad_format.format = MERGE_RECORD_FORMAT + 1;
    let err = Undo::for_replay(&ReplayUndoRequest {
        record: &bad_format,
        kept: &world.record(ANNA),
        gone: &world.record(THIRD),
        links: &world.links(),
        now: world.clock(),
    })
    .expect_err("newer format must be refused");
    assert_eq!(err.for_caller(), RefusalAnswer::UpdateNeeded);

    let mut bad_actor = world.merges[1].record.clone();
    bad_actor.by = MergedBy::Unrecognized(serde_json::json!({"by": "future_actor"}));
    let err = Undo::for_replay(&ReplayUndoRequest {
        record: &bad_actor,
        kept: &world.record(ANNA),
        gone: &world.record(THIRD),
        links: &world.links(),
        now: world.clock(),
    })
    .expect_err("unknown actor must be refused");
    assert_eq!(err.for_caller(), RefusalAnswer::UpdateNeeded);

    // Refuses an already-erased record.
    world.status(ANNA, PersonStatus::Erased);
    let erased = Undo::for_replay(&ReplayUndoRequest {
        record: &world.merges[1].record,
        kept: &world.record(ANNA),
        gone: &world.record(THIRD),
        links: &world.links(),
        now: world.clock(),
    });
    assert_eq!(
        why(erased),
        RefusalCause::RecordClosed {
            record: uuid(ANNA),
            status: PersonStatus::Erased
        }
    );
}
