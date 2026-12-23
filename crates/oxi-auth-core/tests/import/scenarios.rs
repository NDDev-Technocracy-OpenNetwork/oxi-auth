use std::collections::BTreeSet;

use oxi_auth_core::consent::{
    Code, Document, DocumentKey, Language, NewVersion, Published, Text, TextDigest, TextLink,
    VersionLabel,
};
use oxi_auth_core::contact::ContactError;
use oxi_auth_core::import::{
    ImportRefusal, ImportResult, ImportedConsent, ImportedMembership, ImportedName,
    ImportedPassword, ImportedState, Note, OWNER, Part, SignInOutlook,
};
use oxi_auth_core::rights::{MembershipStatus, PersonStatus};
use uuid::Uuid;

use super::world::{HASHES, World, day, former, key, proved, typed};

#[test]
fn the_same_record_again_changes_nothing() {
    let mut world = World::new();
    let dana = world.record(1, "dana");
    let first = world.import(&dana).unwrap();
    assert_eq!(first.result, ImportResult::Created);
    assert_eq!(first.outlook, SignInOutlook::Password);
    assert_eq!(world.addresses(&dana), ["dana*"]);
    let again = world.import(&dana).unwrap();
    assert_eq!(again.result, ImportResult::Unchanged);
    assert!(again.written.is_none() && again.kept.is_empty());
}

#[test]
fn what_changed_only_in_the_older_system_comes_along() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.display_name = Some(ImportedName("Imported label".to_owned()));
    dana.locale = None;
    dana.contacts = vec![proved("rider")];
    dana.password = ImportedPassword::from_hash(HASHES[1]);
    dana.memberships = vec![world.member("manager")];
    let second = world.import(&dana).unwrap();
    assert_eq!(second.result, ImportResult::Updated);
    assert!(second.kept.is_empty());
    assert_eq!(world.addresses(&dana), ["rider*"]);
    let here = world.here(&dana);
    assert_eq!(here.display_name.as_deref(), Some("Imported label"));
    assert_eq!((here.password_version, here.epoch), (Some(2), 2));
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Unchanged);
}

#[test]
fn what_the_person_changed_here_stays_and_is_named_every_time() {
    let mut world = World::new();
    let dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    let here = world.here(&dana);
    here.display_name = Some("Local label".to_owned());
    here.locale = Some("kk".to_owned());
    here.password_version = Some(2);
    here.memberships
        .values_mut()
        .for_each(|m| m.terms.requires_second_factor = true);
    world.prove(&dana, "new");
    world.forget(&dana, "dana");

    let mut newer = dana.clone();
    newer.display_name = Some(ImportedName("Updated label".to_owned()));
    newer.password = ImportedPassword::from_hash(HASHES[1]);
    let all = BTreeSet::from([
        Part::Name,
        Part::Locale,
        Part::Contacts,
        Part::Password,
        Part::Memberships,
    ]);
    for record in [&dana, &newer, &newer] {
        let answer = world.import(record).unwrap();
        assert_eq!(answer.result, ImportResult::Unchanged);
        assert_eq!(answer.kept, all);
    }
    assert_eq!(world.addresses(&dana), ["new"]);
    assert_eq!(
        world.here(&dana).display_name.as_deref(),
        Some("Local label")
    );
}

/// The first sign-in here replaces the hash and leaves the version as it was.
#[test]
fn a_replaced_hash_is_not_a_changed_password() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.password = ImportedPassword::from_hash(HASHES[2]);
    let answer = world.import(&dana).unwrap();
    assert!(answer.changes.password.is_some() && answer.kept.is_empty());
}

#[test]
fn a_password_that_is_taken_away_there_goes_away_here() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.password = None;
    let answer = world.import(&dana).unwrap();
    assert_eq!(answer.outlook, SignInOutlook::CodeOnly);
    assert_eq!(world.here(&dana).password_version, None);
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Unchanged);
}

#[test]
fn an_unproved_address_waits_and_becomes_proved_in_either_system() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.contacts = vec![typed("dana")];
    let first = world.import(&dana).unwrap();
    assert_eq!(first.outlook, SignInOutlook::PasswordAndProof);
    assert_eq!(world.addresses(&dana), ["dana?"]);

    let mut there = world.record(2, "erik");
    there.contacts = vec![typed("erik")];
    world.import(&there).unwrap();
    there.contacts = vec![proved("erik")];
    assert_eq!(
        world.import(&there).unwrap().outlook,
        SignInOutlook::Password
    );
    assert_eq!(world.addresses(&there), ["erik*"]);

    world.prove(&dana, "dana");
    let again = world.import(&dana).unwrap();
    assert_eq!(again.result, ImportResult::Unchanged);
    assert!(
        again.kept.is_empty(),
        "nothing contradicts the older system"
    );
    // The older system drops the address the person has proved here.
    dana.contacts.clear();
    let dropped = world.import(&dana).unwrap();
    assert_eq!(dropped.kept, BTreeSet::from([Part::Contacts]));
    assert_eq!(world.addresses(&dana), ["dana*"]);
}

#[test]
fn a_waiting_address_without_a_password_needs_help() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.contacts = vec![typed("dana")];
    dana.password = ImportedPassword::from_hash("!erased:1");
    dana.left_out = vec![Note::PasswordNotAccepted];
    let answer = world.import(&dana).unwrap();
    assert_eq!(answer.outlook, SignInOutlook::NeedsHelp);
    assert_eq!(answer.left_out, [Note::PasswordNotAccepted]);
}

#[test]
fn the_second_of_two_people_with_one_address_is_refused_by_the_number_of_the_first() {
    let mut world = World::new();
    let first = world.record(1, "dana");
    let mut second = world.record(2, "DANA");
    world.import(&first).unwrap();
    let refused = world.import(&second).unwrap_err();
    assert_eq!(refused, ImportRefusal::AddressTaken { person: first.id });
    assert!(!world.people.contains_key(&second.id));
    // The project sends the second one without the address.
    second.contacts.clear();
    let answer = world.import(&second).unwrap();
    assert_eq!(answer.outlook, SignInOutlook::NeedsHelp);
}

#[test]
fn an_unproved_address_of_somebody_else_is_left_out_and_nobody_is_refused() {
    let mut world = World::new();
    let owner = world.record(1, "dana");
    world.import(&owner).unwrap();
    let mut mistaken = world.record(2, "dana");
    mistaken.contacts = vec![typed("dana")];
    let answer = world.import(&mistaken).unwrap();
    let note = Note::AddressOfAnother { person: owner.id };
    assert_eq!(
        (answer.result, &answer.left_out[..]),
        (ImportResult::Created, &[note][..])
    );
    assert_eq!(answer.outlook, SignInOutlook::NeedsHelp);

    // Two waiting ones: the address waits for the first.
    let [mut third, mut fourth] = [world.record(3, "erik"), world.record(4, "erik")];
    third.contacts = vec![typed("erik")];
    fourth.contacts = vec![typed("erik")];
    world.import(&third).unwrap();
    let answer = world.import(&fourth).unwrap();
    assert_eq!(
        answer.left_out,
        [Note::AddressOfAnother { person: third.id }]
    );
    // A stranger proves it here before the third person comes: the third keeps everything else.
    world.prove(&owner, "erik");
    let answer = world.import(&third).unwrap();
    assert_eq!(answer.left_out, [note]);
    assert_eq!(answer.outlook, SignInOutlook::NeedsHelp);
}

#[test]
fn an_address_moves_from_one_person_to_another() {
    let mut world = World::new();
    let [mut dana, mut erik] = [world.record(1, "dana"), world.record(2, "erik")];
    world.import(&dana).unwrap();
    world.import(&erik).unwrap();
    dana.contacts = vec![proved("other")];
    erik.contacts = vec![proved("dana")];
    world.import(&dana).unwrap();
    world.import(&erik).unwrap();
    assert_eq!(world.addresses(&dana), ["other*"]);
    assert_eq!(world.addresses(&erik), ["dana*"]);
}

#[test]
fn a_main_address_chosen_here_stays_the_main_one() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.contacts = vec![proved("one"), typed("ONE"), proved("two")];
    world.import(&dana).unwrap();
    assert_eq!(world.addresses(&dana), ["one*", "two"]);
    for row in &mut world.here(&dana).contacts {
        row.is_primary = !row.is_primary;
    }
    let answer = world.import(&dana).unwrap();
    assert_eq!(answer.kept, BTreeSet::from([Part::Contacts]));
    assert_eq!(world.addresses(&dana), ["one", "two*"]);
}

#[test]
fn a_block_comes_along_and_a_block_from_here_is_not_lifted() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.state = ImportedState::Blocked;
    let blocked = world.import(&dana).unwrap();
    assert_eq!(blocked.outlook, SignInOutlook::Blocked);
    assert!(blocked.changes.signs_out);
    dana.state = ImportedState::Active;
    assert_eq!(
        world.import(&dana).unwrap().outlook,
        SignInOutlook::Password
    );

    world.here(&dana).status = PersonStatus::Blocked;
    let kept = world.import(&dana).unwrap();
    assert_eq!(kept.kept, BTreeSet::from([Part::State]));
    assert_eq!(kept.outlook, SignInOutlook::Blocked);
    // The older system blocks the person as well and changes its mind.
    for state in [ImportedState::Blocked, ImportedState::Active] {
        dana.state = state;
        world.import(&dana).unwrap();
        assert_eq!(world.here(&dana).status, PersonStatus::Blocked);
    }
}

#[test]
fn nothing_touches_a_record_that_is_leaving_merged_or_erased_here() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.display_name = None;
    dana.password = ImportedPassword::from_hash(HASHES[1]);
    for status in [
        PersonStatus::Leaving,
        PersonStatus::Merged,
        PersonStatus::Erased,
        PersonStatus::Unrecognized,
    ] {
        world.here(&dana).status = status;
        let answer = world.import(&dana).unwrap();
        assert_eq!(answer.result, ImportResult::Unchanged, "{status:?}");
        assert_eq!(answer.kept, BTreeSet::from([Part::State]));
    }
}

#[test]
fn the_number_of_an_erased_person_is_taken_without_data() {
    let mut world = World::new();
    let mut gone = world.record(1, "dana");
    gone.state = ImportedState::Erased;
    let answer = world.import(&gone).unwrap();
    assert_eq!(answer.outlook, SignInOutlook::Erased);
    assert!(world.addresses(&gone).is_empty());
    assert_eq!(world.import(&gone).unwrap().result, ImportResult::Unchanged);

    let mut erik = world.record(2, "erik");
    world.import(&erik).unwrap();
    erik.state = ImportedState::Erased;
    assert_eq!(world.import(&erik).unwrap_err(), ImportRefusal::EraseHere);
}

#[test]
fn a_membership_ended_here_stays_ended_and_one_given_here_stays() {
    let mut world = World::new();
    let dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    let organization = world.organization;
    let ended = world
        .here(&dana)
        .memberships
        .get_mut(&organization)
        .unwrap();
    ended.status = MembershipStatus::Ended;
    let answer = world.import(&dana).unwrap();
    assert_eq!(answer.kept, BTreeSet::from([Part::Memberships]));
    assert_eq!(answer.outlook, SignInOutlook::NoMembership);

    let mut erik = world.record(2, "erik");
    erik.memberships.clear();
    world.import(&erik).unwrap();
    // An administrator lets the person in here.
    let given = world.here(&dana).memberships[&organization].clone();
    world.here(&erik).memberships.insert(organization, {
        let mut given = given;
        given.status = MembershipStatus::Active;
        given
    });
    let answer = world.import(&erik).unwrap();
    assert!(answer.kept.is_empty() && answer.changes.memberships.is_empty());
    assert_eq!(answer.outlook, SignInOutlook::Password);
}

#[test]
fn a_membership_that_is_over_there_ends_here() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.memberships.clear();
    assert_eq!(
        world.import(&dana).unwrap().outlook,
        SignInOutlook::NoMembership
    );
    let organization = world.organization;
    assert_eq!(
        world.here(&dana).memberships[&organization].status,
        MembershipStatus::Ended
    );
    dana.memberships = vec![world.member("mechanic")];
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Updated);
}

#[test]
fn a_record_that_points_nowhere_is_refused() {
    let mut world = World::new();
    let dana = world.record(1, "dana");
    let organization = world.organization;
    let refused = |change: &dyn Fn(&mut ImportedMembership)| {
        let mut record = dana.clone();
        change(&mut record.memberships[0]);
        world.decide(&record).unwrap_err()
    };
    let nowhere = Uuid::from_u128(77);
    assert_eq!(
        refused(&|m| m.tenant_id = nowhere),
        ImportRefusal::UnknownOrganization {
            organization: nowhere
        }
    );
    let unknown = ImportRefusal::UnknownRole { organization };
    assert_eq!(refused(&|m| m.roles[0].role = "pilot".to_owned()), unknown);
    assert_eq!(refused(&|m| m.roles[0].place = nowhere), unknown);
    // An owner owns the whole organization.
    assert_eq!(refused(&|m| m.roles[0].role = OWNER.to_owned()), unknown);
    let mut twice = dana.clone();
    twice.memberships.push(world.member("manager"));
    assert_eq!(
        world.decide(&twice).unwrap_err(),
        ImportRefusal::OrganizationTwice { organization }
    );

    world.import(&dana).unwrap();
    world.key = key("another salt");
    assert_eq!(world.decide(&dana).unwrap_err(), ImportRefusal::AnotherSalt);
    world.here(&dana).written = None;
    assert_eq!(world.decide(&dana).unwrap_err(), ImportRefusal::NumberTaken);
}

#[test]
fn a_merged_record_leads_to_the_one_that_stayed() {
    let mut world = World::new();
    let [mut old, mut kept] = [world.record(1, "dana"), world.record(2, "rider")];
    world.import(&old).unwrap();
    let merged = ImportedState::Merged { into: kept.id };
    old.state = merged;
    let refused = world.import(&old).unwrap_err();
    assert_eq!(refused, ImportRefusal::UnknownPerson { person: kept.id });

    world.import(&kept).unwrap();
    let answer = world.import(&old).unwrap();
    assert_eq!(answer.outlook, SignInOutlook::Merged);
    assert!(answer.changes.signs_out);
    let here = world.here(&old);
    assert_eq!(
        (here.status, here.merged_into),
        (PersonStatus::Merged, Some(kept.id))
    );
    assert!(here.contacts.is_empty() && here.password_version.is_none());
    assert!(
        here.memberships
            .values()
            .all(|m| m.status == MembershipStatus::Ended)
    );
    let again = world.import(&old).unwrap();
    assert_eq!(
        (again.result, again.kept.len()),
        (ImportResult::Unchanged, 0)
    );

    // The address stays with the one who stayed. It does not sign in.
    kept.contacts.push(former("dana"));
    world.import(&kept).unwrap();
    assert_eq!(world.addresses(&kept), ["dana-", "rider*"]);
    // Nobody can be led to a merged record.
    let mut third = world.record(3, "erik");
    third.state = ImportedState::Merged { into: old.id };
    let refused = world.import(&third).unwrap_err();
    assert_eq!(refused, ImportRefusal::UnknownPerson { person: old.id });

    // The older system undoes the merge.
    kept.contacts.pop();
    old.state = ImportedState::Active;
    world.import(&kept).unwrap();
    let back = world.import(&old).unwrap();
    assert_eq!(back.outlook, SignInOutlook::Password);
    assert_eq!(world.addresses(&old), ["dana*"]);
}

#[test]
fn a_record_changed_here_is_not_merged_by_an_import() {
    let mut world = World::new();
    let [mut old, kept] = [world.record(1, "dana"), world.record(2, "rider")];
    world.import(&old).unwrap();
    world.import(&kept).unwrap();
    world.prove(&old, "new");
    old.state = ImportedState::Merged { into: kept.id };
    assert_eq!(world.import(&old).unwrap_err(), ImportRefusal::MergeHere);
    world.forget(&old, "new");
    world.here(&old).has_second_factor = true;
    assert_eq!(world.import(&old).unwrap_err(), ImportRefusal::MergeHere);
    world.here(&old).has_second_factor = false;
    world.here(&old).password_version = Some(9);
    assert_eq!(world.import(&old).unwrap_err(), ImportRefusal::MergeHere);
}

#[test]
fn an_address_becomes_a_former_one_and_back() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.contacts = vec![proved("one"), proved("two")];
    world.import(&dana).unwrap();
    dana.contacts = vec![former("one"), proved("two")];
    world.import(&dana).unwrap();
    assert_eq!(world.addresses(&dana), ["one-", "two*"]);
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Unchanged);
    dana.contacts = vec![proved("one"), proved("two")];
    world.import(&dana).unwrap();
    assert_eq!(world.addresses(&dana), ["one*", "two"]);
}

#[test]
fn reimport_advances_the_password_version_only_when_it_writes_the_password() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.password_version = Some(7);
    world.import(&dana).unwrap();
    assert_eq!(world.here(&dana).password_version, Some(7));

    // A new hash with a lower source version still advances the local counter.
    dana.password = ImportedPassword::from_hash(HASHES[1]);
    dana.password_version = Some(4);
    let answer = world.import(&dana).unwrap();
    assert!(answer.changes.signs_out);
    assert_eq!(world.here(&dana).password_version, Some(8));
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Unchanged);
    assert_eq!(world.here(&dana).password_version, Some(8));

    // A change to the source version alone also counts.
    dana.password_version = Some(12);
    assert!(world.import(&dana).unwrap().changes.signs_out);
    assert_eq!(world.here(&dana).password_version, Some(12));

    // The person changed the password here after the last import.
    world.here(&dana).password_version = Some(13);
    dana.password_version = Some(15);
    assert_eq!(
        world.import(&dana).unwrap().kept,
        BTreeSet::from([Part::Password])
    );
    assert_eq!(world.here(&dana).password_version, Some(13));
}

#[test]
fn a_role_for_a_time_given_here_keeps_the_membership() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    let organization = world.organization;
    let membership = world.here(&dana).memberships.get_mut(&organization);
    membership.unwrap().has_own_roles = true;
    dana.memberships.clear();
    let answer = world.import(&dana).unwrap();
    assert!(answer.changes.memberships.is_empty());
    assert_eq!(answer.kept, BTreeSet::from([Part::Memberships]));
}

#[test]
fn consents_come_with_the_moment_they_were_given_and_only_once() {
    let mut world = World::new();
    let key = DocumentKey {
        organization: None,
        code: Code::new("privacy_policy").unwrap(),
    };
    let language = Language::new("kk").unwrap();
    let empty = Document::empty(key.clone());
    let version = NewVersion {
        label: VersionLabel::new("2021-01").unwrap(),
        in_force_from: day(1),
        accept_again: true,
        lasts_days: Some(30),
        texts: vec![Text {
            language: language.clone(),
            digest: TextDigest::of(b"text"),
            link: TextLink::new("https://example.org/privacy").unwrap(),
        }],
    };
    let Published::New(version) = empty.publish(version).unwrap() else {
        panic!("published before");
    };
    let consent = ImportedConsent {
        document: key.clone(),
        version: version.label.clone(),
        language,
        method: Code::new("checkbox_app").unwrap(),
        accepted_at: day(3),
        withdrawn_at: None,
    };
    let mut dana = world.record(1, "dana");
    dana.consents = vec![consent];
    assert_eq!(
        world.decide(&dana).unwrap_err(),
        ImportRefusal::UnknownDocument
    );
    world.around.documents = vec![Document::load(key, vec![version]).unwrap()];
    let first = world.import(&dana).unwrap();
    assert_eq!(first.changes.consents.len(), 1);
    assert_eq!(first.changes.consents[0].at, day(3));
    assert_eq!(world.import(&dana).unwrap().result, ImportResult::Unchanged);
    dana.consents[0].withdrawn_at = Some(day(5));
    let withdrawn = world.import(&dana).unwrap();
    assert_eq!(withdrawn.changes.consents.len(), 1);
    assert_eq!(withdrawn.changes.consents[0].at, day(5));
    dana.consents[0].version = VersionLabel::new("2099").unwrap();
    assert_eq!(
        world.decide(&dana).unwrap_err(),
        ImportRefusal::UnknownDocument
    );
}

/// A session of the older system opens one here only until all sessions were ended here.
#[test]
fn a_sign_out_here_is_seen_and_our_own_is_not() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    world.import(&dana).unwrap();
    dana.password = ImportedPassword::from_hash(HASHES[1]);
    world.import(&dana).unwrap();
    let is_open = |world: &mut World| {
        let here = world.here(&dana);
        here.written
            .as_ref()
            .unwrap()
            .is_still_signed_in(here.epoch)
    };
    assert!(is_open(&mut world));
    world.here(&dana).epoch += 1;
    assert!(!is_open(&mut world));
    let mut later = dana.clone();
    later.password = ImportedPassword::from_hash(HASHES[2]);
    world.import(&later).unwrap();
    assert!(!is_open(&mut world), "an import must not hide the sign-out");
}

#[test]
fn nothing_personal_is_written_down_or_shown() {
    let mut world = World::new();
    let mut dana = world.record(1, "dana");
    dana.left_out = vec![Note::AddressNotAccepted {
        why: ContactError::EmailNameNotLatin,
    }];
    let decision = world.import(&dana).unwrap();
    let written = serde_json::to_string(&decision.written).unwrap();
    for shown in [written, format!("{dana:?}"), format!("{decision:?}")] {
        for secret in ["dana", "$argon2id$"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}

#[test]
fn a_leaving_person_imports_idempotently_and_stays_back_after_give_back() {
    let mut world = World::new();
    let asked_at = day(2);
    let until = day(15);

    // 1. Invalid leaving dates (until < asked_at) are refused even outside ImportLine.
    let mut bad = world.record(1, "bad");
    bad.state = ImportedState::Leaving {
        asked_at: until,
        until: asked_at,
    };
    assert_eq!(
        world.decide(&bad).unwrap_err(),
        ImportRefusal::ReturnBeforeRequest
    );

    // 2. Brand-new leaving person imports with full data, epoch = 2, and outlook = Erased.
    let mut dana = world.record(1, "dana");
    dana.state = ImportedState::Leaving { asked_at, until };
    let first = world.import(&dana).unwrap();
    assert_eq!(first.result, ImportResult::Created);
    assert_eq!(first.changes.state, Some(dana.state));
    assert!(first.kept.is_empty());
    assert_eq!(first.outlook, SignInOutlook::Erased);
    assert_eq!(world.here(&dana).status, PersonStatus::Leaving);
    assert_eq!(world.here(&dana).epoch, 2);

    // Another record cannot merge into a leaving person.
    let mut other = world.record(2, "other");
    other.state = ImportedState::Merged { into: dana.id };
    assert_eq!(
        world.decide(&other).unwrap_err(),
        ImportRefusal::UnknownPerson { person: dana.id }
    );

    // 3. Idempotent repeat with the exact same leaving state writes nothing and keeps nothing.
    let repeat = world.import(&dana).unwrap();
    assert_eq!(repeat.result, ImportResult::Unchanged);
    assert!(repeat.written.is_none());
    assert!(repeat.kept.is_empty());
    assert_eq!(repeat.outlook, SignInOutlook::Erased);

    // Different dates or Active while still leaving here are ignored with Part::State kept.
    let mut different_dates = dana.clone();
    different_dates.state = ImportedState::Leaving {
        asked_at: day(3),
        until: day(20),
    };
    let kept_diff = world.import(&different_dates).unwrap();
    assert_eq!(kept_diff.result, ImportResult::Unchanged);
    assert_eq!(kept_diff.kept, BTreeSet::from([Part::State]));
    assert_eq!(kept_diff.outlook, SignInOutlook::Erased);

    // 4. After give_back returns Dana to Active here, repeating the leaving import MUST NOT move
    //    her back into Leaving.
    world.here(&dana).status = PersonStatus::Active;
    world.here(&dana).given_back_at = Some(day(10));
    let after_give_back = world.import(&dana).unwrap();
    assert_eq!(after_give_back.result, ImportResult::Unchanged);
    assert!(after_give_back.changes.state.is_none());
    assert!(after_give_back.written.is_none());
    assert_eq!(after_give_back.kept, BTreeSet::from([Part::State]));
    assert_eq!(after_give_back.outlook, SignInOutlook::Password);
    assert_eq!(world.here(&dana).status, PersonStatus::Active);

    // 5. An existing Active person transitions to Leaving, signs out, and bumps epoch.
    let mut erik = world.record(3, "erik");
    world.import(&erik).unwrap();
    assert_eq!(world.here(&erik).epoch, 1);
    erik.state = ImportedState::Leaving { asked_at, until };
    let leaving = world.import(&erik).unwrap();
    assert_eq!(leaving.result, ImportResult::Updated);
    assert!(leaving.changes.signs_out);
    assert_eq!(leaving.changes.state, Some(erik.state));
    assert_eq!(leaving.outlook, SignInOutlook::Erased);
    assert_eq!(world.here(&erik).status, PersonStatus::Leaving);
    assert_eq!(world.here(&erik).epoch, 2);
}
