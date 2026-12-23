//! What each of them may do once inside.

use std::collections::BTreeSet;

use chrono::Duration;
use oxi_auth_core::access_key::{
    Caller, DoorState, Holder, HolderStatus, KeyRow, ServiceRow, ServiceTokenError, Warning,
    warning_about_owners,
};
use oxi_auth_core::audit::Authorship;
use oxi_auth_core::delegation::{Acting, Actor, CommandKey, ResultCommand, StateKey, SubjectRow};
use oxi_auth_core::rights::{
    self, Access, AssignmentRow, Confirmation, MemberRows, MembershipStatus, Performer,
    PermissionCatalog, PermissionSpec, PersonStatus, PersonalEffect, PersonalRow, PlacePath,
    PlaceRow, PlaceStatus, PlaceTree, Question, Refusal, Rights, RoleRow, Scope, Source, Term,
    check_operator,
};

use super::world::{AGENT, HOLDERS, SERVICE, at, issue, uuid};

const ROOT: u32 = 1;
const BRANCH: u32 = 2;

fn catalog() -> PermissionCatalog {
    let spec = |code: &str| PermissionSpec {
        code: code.to_owned(),
        scope: Scope::Place,
        implies: vec![],
        confirmation: rights::ConfirmationRule::Person,
        performers: vec![Performer::Person, Performer::Service],
    };
    PermissionCatalog::new(vec![spec("cases.view"), spec("cases.edit")]).unwrap()
}

fn path(ids: &[u32]) -> PlacePath {
    PlacePath::try_from(ids.iter().copied().map(uuid).collect::<Vec<_>>()).unwrap()
}

/// The branch is suspended.
fn tree() -> PlaceTree {
    PlaceTree::new(vec![
        PlaceRow {
            path: path(&[ROOT]),
            status: PlaceStatus::Active,
        },
        PlaceRow {
            path: path(&[ROOT, BRANCH]),
            status: PlaceStatus::Suspended,
        },
    ])
    .unwrap()
}

fn rows(id: u32, holder: rights::Holder, role: Option<(bool, &[&str], &[u32])>) -> MemberRows {
    MemberRows {
        person_id: uuid(id),
        holder,
        root: uuid(ROOT),
        person: PersonStatus::Active,
        membership: MembershipStatus::Active,
        assignments: role
            .map(|(is_owner, codes, place)| AssignmentRow {
                id: uuid(100 + id),
                role: RoleRow {
                    id: uuid(200 + id),
                    is_owner,
                    permissions: codes.iter().map(|code| (*code).to_owned()).collect(),
                },
                place: path(place),
                term: Term::default(),
            })
            .into_iter()
            .collect(),
        personal: vec![],
    }
}

fn service() -> ServiceRow {
    ServiceRow {
        id: uuid(51),
        organization: uuid(ROOT),
        client_id: "reports".to_owned(),
        status: HolderStatus::Active,
        audiences: BTreeSet::from(["https://reports.example.org".to_owned()]),
        token_secs: 300,
        refuse_tokens_until: None,
    }
}

fn caller(key: &KeyRow) -> Caller {
    Caller::Service {
        organization: uuid(ROOT),
        service: uuid(51),
        key: key.id,
    }
}

#[test]
fn service_gets_a_short_token_without_rights() {
    let key = issue(SERVICE).row;
    let audience = Some("https://reports.example.org".to_owned());
    let token = service()
        .token(caller(&key), &key, audience.clone(), at(0))
        .unwrap();
    assert_eq!(token.lifetime, Duration::minutes(5));
    assert_eq!(token.spec.sub, "service:reports");
    assert_eq!(token.spec.audience, audience);
    assert!(token.spec.scopes.is_empty() && token.spec.sid.is_none());

    let elsewhere = service().token(
        caller(&key),
        &key,
        Some("https://x.example".to_owned()),
        at(0),
    );
    assert_eq!(elsewhere.err(), Some(ServiceTokenError::AudienceNotAllowed));
    let agent = Caller::Agent {
        organization: uuid(ROOT),
        agent: uuid(51),
        key: key.id,
    };
    for stranger in [agent, Caller::Operator { key: key.id }] {
        let answer = service().token(stranger, &key, None, at(0));
        assert_eq!(answer.err(), Some(ServiceTokenError::OtherService));
    }
}

#[test]
fn token_never_outlives_its_key() {
    for left in 0..400 {
        let mut key = issue(SERVICE).row;
        key.expires_at = Some(at(left));
        match service().token(caller(&key), &key, None, at(0)) {
            Ok(token) => assert_eq!(token.lifetime.num_seconds(), left.min(300)),
            Err(error) => assert_eq!((left, error), (0, ServiceTokenError::KeyIsOver)),
        }
    }
    let mut greedy = service();
    greedy.token_secs = 86_400;
    let key = issue(SERVICE).row;
    let token = greedy.token(caller(&key), &key, None, at(0)).unwrap();
    assert_eq!(token.lifetime, Duration::minutes(15));
}

#[test]
fn disabled_service_and_revoked_key_never_get_a_token() {
    let key = issue(SERVICE).row;
    let mut disabled = service();
    disabled.status = HolderStatus::Disabled;
    assert_eq!(
        disabled.token(caller(&key), &key, None, at(10)).err(),
        Some(ServiceTokenError::ServiceDisabled)
    );

    let mut revoked_key = issue(SERVICE).row;
    revoked_key.revoked_at = Some(at(5));
    assert_eq!(
        service()
            .token(caller(&revoked_key), &revoked_key, None, at(10))
            .err(),
        Some(ServiceTokenError::KeyIsOver)
    );

    let mut expired_key = issue(SERVICE).row;
    expired_key.expires_at = Some(at(5));
    assert_eq!(
        service()
            .token(caller(&expired_key), &expired_key, None, at(10))
            .err(),
        Some(ServiceTokenError::KeyIsOver)
    );

    // Replacement overlap caps token lifetime and refuses once overlap ends.
    let replaced_key = issue(SERVICE).row;
    let replaced_key_id = replaced_key.id;
    let replaced_key = replaced_key.ended(&oxi_auth_core::access_key::KeyEnd {
        key: replaced_key_id,
        works_until: at(45),
        reason: oxi_auth_core::access_key::KeyEndReason::Replaced,
    });
    let tok = service()
        .token(caller(&replaced_key), &replaced_key, None, at(10))
        .unwrap();
    assert_eq!(tok.lifetime, Duration::seconds(35));
    assert_eq!(
        service()
            .token(caller(&replaced_key), &replaced_key, None, at(45))
            .err(),
        Some(ServiceTokenError::KeyIsOver)
    );
}

#[test]
fn tokens_from_before_a_revocation_are_refused() {
    let mut row = service();
    assert!(row.takes_token(at(10).timestamp()));
    row.refuse_tokens_until = Some(at(10) + Duration::milliseconds(700));
    for (second, taken) in [(9, false), (10, false), (11, true)] {
        assert_eq!(row.takes_token(at(second).timestamp()), taken, "{second}");
    }
    row.status = HolderStatus::Disabled;
    assert!(!row.takes_token(at(11).timestamp()));
}

/// Whoever has the key of a service has all it may do.
#[test]
fn key_of_a_service_is_given_only_to_one_who_has_all_its_rights() {
    let catalog = catalog();
    let person = |role| rows(31, rights::Holder::Person, role);
    let worker = rows(
        51,
        rights::Holder::Service,
        Some((false, &["cases.view", "cases.edit"], &[ROOT])),
    );
    let ask = |actor: &MemberRows, service: &MemberRows| {
        Rights::of_member(&catalog, actor, at(0)).may_take_key_of(service)
    };
    let owner = person(Some((true, &[], &[ROOT])));
    assert_eq!(ask(&owner, &worker), Ok(()));
    let equal = person(Some((false, &["cases.view", "cases.edit"], &[ROOT])));
    assert_eq!(ask(&equal, &worker), Ok(()));
    for weaker in [
        person(Some((false, &["cases.view"], &[ROOT]))),
        person(Some((
            false,
            &["cases.view", "cases.edit"],
            &[ROOT, BRANCH],
        ))),
        person(None),
    ] {
        assert!(matches!(
            ask(&weaker, &worker),
            Err(Refusal::Exceeds { .. })
        ));
    }
    // A deny of the service takes away from it and asks for nothing.
    let mut denied = worker.clone();
    denied.personal.push(PersonalRow {
        id: uuid(7),
        permission: "cases.edit".to_owned(),
        effect: PersonalEffect::Deny,
        place: path(&[ROOT]),
        term: Term::default(),
    });
    let viewer = person(Some((false, &["cases.view"], &[ROOT])));
    assert_eq!(ask(&equal, &denied), Ok(()));
    let _ = ask(&viewer, &denied);
    // A service without roles can do nothing, so its key gives nothing.
    let idle = rows(51, rights::Holder::Service, None);
    assert_eq!(ask(&viewer, &idle), Ok(()));
}

#[test]
fn agent_with_a_key_and_no_delegation_can_do_nothing() {
    let subject = SubjectRow::new(path(&[ROOT]), "trial".to_owned(), "1".to_owned()).unwrap();
    let Holder::Agent { agent, .. } = AGENT else {
        unreachable!()
    };
    assert!(subject.rights_row().is_none());
    let command = ResultCommand {
        key: CommandKey::from([1; 32]),
        parent: None,
        result: StateKey::from([2; 32]),
    };
    // Even if somebody claims that the rights were fine.
    let yes = Access::Allowed(Source::Owner {
        assignment: uuid(9),
    });
    for access in [None, Some(yes)] {
        let acting = Acting::Agent {
            agent,
            delegation: uuid(8),
            generation: 1,
            access,
        };
        assert!(subject.accept(command, &acting, None, at(1)).is_err());
    }
}

#[test]
fn operator_is_stopped_by_no_rule() {
    let key = uuid(1);
    let (catalog, tree) = (catalog(), tree());
    let owner = rows(31, rights::Holder::Person, Some((true, &[], &[ROOT])));
    let question = |place| Question {
        permission: "cases.edit",
        place: uuid(place),
        confirmation: Confirmation::Absent,
    };
    // The owner has to confirm, and at the suspended branch is refused.
    let rights = Rights::of_member(&catalog, &owner, at(0));
    for place in [ROOT, BRANCH] {
        assert!(matches!(
            rights.check(&tree, question(place)),
            Access::Denied(_)
        ));
        assert_eq!(
            check_operator(&tree, uuid(place), key),
            Access::Allowed(Source::Operator { key })
        );
    }
    // There is nothing to do at a place that does not exist.
    assert!(matches!(
        check_operator(&tree, uuid(77), key),
        Access::Denied(_)
    ));
}

#[test]
fn operator_is_warned_about_the_last_owner() {
    let owner = |id| rows(id, rights::Holder::Person, Some((true, &[], &[ROOT])));
    let warning = Some(Warning::NoOwnerLeft {
        organization: uuid(ROOT),
    });
    let alone = [owner(31)];
    assert_eq!(warning_about_owners(&alone[0], &alone, at(0)), warning);
    let two = [owner(31), owner(32)];
    assert_eq!(warning_about_owners(&two[0], &two, at(0)), None);
    let worker = rows(33, rights::Holder::Person, None);
    assert_eq!(warning_about_owners(&worker, &alone, at(0)), None);
}

#[test]
fn door_knows_why_it_is_shut_and_when_it_will_be() {
    let key = |expires: Option<i64>, revoked: Option<i64>| {
        let mut key = issue(Holder::Operator).row;
        key.expires_at = expires.map(at);
        key.revoked_at = revoked.map(at);
        key
    };
    let door = |keys: &[KeyRow]| DoorState::of(keys, at(10));
    let open = |until: Option<i64>| DoorState::Open {
        until: until.map(at),
    };
    let others = [issue(AGENT).row, issue(SERVICE).row];
    for (keys, expected) in [
        (vec![], DoorState::Shut),
        (others.to_vec(), DoorState::Shut),
        (vec![key(None, None)], open(None)),
        (vec![key(Some(11), None)], open(Some(11))),
        (
            vec![key(Some(11), None), key(Some(20), None)],
            open(Some(20)),
        ),
        (vec![key(Some(20), None), key(None, None)], open(None)),
        (vec![key(Some(10), None)], DoorState::ShutByTerm),
        (vec![key(None, Some(9))], DoorState::Shut),
        // Revoked long before its term, and revoked when it was over already.
        (vec![key(Some(9), Some(5))], DoorState::Shut),
        (vec![key(Some(5), Some(9))], DoorState::ShutByTerm),
        // The last one to go tells why.
        (
            vec![key(None, Some(3)), key(Some(8), None)],
            DoorState::ShutByTerm,
        ),
        (
            vec![key(Some(3), None), key(None, Some(8))],
            DoorState::Shut,
        ),
    ] {
        assert_eq!(door(&keys), expected, "{keys:?}");
        assert_eq!(
            expected.is_open(),
            matches!(expected, DoorState::Open { .. })
        );
    }
}

#[test]
fn end_of_the_last_key_is_announced_two_weeks_ahead() {
    let day = 86_400;
    let until = |seconds| DoorState::Open {
        until: Some(at(seconds)),
    };
    for (left, said) in [
        (14 * day + 1, None),
        (14 * day, Some(14)),
        (day, Some(1)),
        (day - 1, Some(0)),
    ] {
        assert_eq!(until(left).ends_soon(at(0)), said, "{left}");
    }
    assert_eq!(DoorState::Open { until: None }.ends_soon(at(0)), None);
    assert_eq!(DoorState::ShutByTerm.ends_soon(at(0)), None);
}

/// The client does not see what Operator does, and does see that it has a key.
#[test]
fn audit_log_shows_keys_of_operator_and_not_its_work() {
    let oxi = Authorship::from(&Actor::Operator { key: uuid(1) });
    assert_eq!(oxi, Authorship::LeftToOperator);
    let actions = HOLDERS.map(|holder| issue(holder).event.action().as_str());
    assert_eq!(
        actions,
        [
            "agent_key_issued",
            "service_key_issued",
            "operator_key_issued"
        ]
    );
}
