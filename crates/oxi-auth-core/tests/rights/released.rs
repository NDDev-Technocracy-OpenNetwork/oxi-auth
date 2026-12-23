//! A permission keeps the meaning it was released with.

use oxi_auth_core::rights::{
    CatalogConflict, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, Scope,
};

fn spec(code: &str, scope: Scope, implies: &[&str]) -> PermissionSpec {
    PermissionSpec {
        code: code.to_owned(),
        scope,
        implies: implies.iter().map(|code| (*code).to_owned()).collect(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person],
    }
}

fn place(code: &str, implies: &[&str]) -> PermissionSpec {
    spec(code, Scope::Place, implies)
}

fn catalog(specs: Vec<PermissionSpec>, retired: &[&str]) -> PermissionCatalog {
    let retired = retired.iter().map(|code| (*code).to_owned()).collect();
    PermissionCatalog::of_project(specs, retired).expect("a correct catalog")
}

/// `c` brings `b`, and `b` brings `a`.
fn first() -> PermissionCatalog {
    catalog(
        vec![place("a", &[]), place("b", &["a"]), place("c", &["b"])],
        &[],
    )
}

fn conflicting(next: &PermissionCatalog) -> Vec<String> {
    let conflicts = next.conflicts(&first().as_released());
    let mut codes: Vec<String> = conflicts
        .into_iter()
        .map(|conflict| match conflict {
            CatalogConflict::Scope { code, .. } => format!("scope {code}"),
            CatalogConflict::Implies { code, .. } => format!("implies {code}"),
        })
        .collect();
    codes.sort_unstable();
    codes
}

#[test]
fn what_may_change_after_a_release() {
    let none: [&str; 0] = [];
    assert_eq!(conflicting(&first()), none);
    // Who may use it and how it is confirmed is decided by each release for itself.
    let mut confirmed = place("a", &[]);
    confirmed.confirmation = ConfirmationRule::PersonOrDelegation;
    confirmed.performers = vec![Performer::Person, Performer::Agent];
    let next = catalog(vec![confirmed, place("b", &["a"]), place("c", &["b"])], &[]);
    assert_eq!(conflicting(&next), none);
    // A new permission brings released ones.
    let next = catalog(
        vec![
            place("a", &[]),
            place("b", &["a"]),
            place("c", &["b"]),
            place("d", &["c"]),
        ],
        &[],
    );
    assert_eq!(conflicting(&next), none);
    assert!(next.unmentioned(&first().as_released()).is_empty());
    // The same meaning said in another way.
    let next = catalog(
        vec![place("a", &[]), place("b", &["a"]), place("c", &["b", "a"])],
        &[],
    );
    assert_eq!(conflicting(&next), none);
    // A newer release has more, and this one goes on.
    assert_eq!(first().conflicts(&next.as_released()), []);
}

#[test]
fn what_may_not_change_after_a_release() {
    let a = || place("a", &[]);
    let next = catalog(
        vec![
            spec("a", Scope::Organization, &[]),
            place("b", &["a"]),
            place("c", &["b"]),
        ],
        &[],
    );
    assert_eq!(conflicting(&next), ["scope a"]);
    // One step lost, and with it everything that came through it.
    let next = catalog(vec![a(), place("b", &[]), place("c", &["b"])], &[]);
    assert_eq!(conflicting(&next), ["implies b", "implies c"]);
    // One step more: a neighbour would not know that a deny of `n` closes `a`.
    let next = catalog(
        vec![
            place("n", &[]),
            place("a", &["n"]),
            place("b", &["a"]),
            place("c", &["b"]),
        ],
        &[],
    );
    assert_eq!(conflicting(&next), ["implies a", "implies b", "implies c"]);
}

#[test]
fn a_retired_step_does_not_take_the_next_one_along() {
    let next = catalog(vec![place("a", &[]), place("c", &["a"])], &["b"]);
    assert_eq!(conflicting(&next), Vec::<String>::new());
    let next = catalog(vec![place("a", &[]), place("c", &[])], &["b"]);
    assert_eq!(conflicting(&next), ["implies c"]);
}

#[test]
fn a_forgotten_permission_is_named_and_a_known_catalog_is_recognized() {
    let released = first().as_released();
    let forgets = catalog(vec![place("a", &[]), place("b", &["a"])], &[]);
    assert_eq!(forgets.unmentioned(&released), ["c"]);
    let retires = catalog(vec![place("a", &[]), place("b", &["a"])], &["c"]);
    assert!(retires.unmentioned(&released).is_empty());

    let reordered = catalog(
        vec![place("c", &["b"]), place("b", &["a"]), place("a", &[])],
        &[],
    );
    assert_eq!(first().fingerprint(), reordered.fingerprint());
    assert_ne!(first().fingerprint(), forgets.fingerprint());
    assert_ne!(forgets.fingerprint(), retires.fingerprint());
}

#[test]
fn retiring_an_intermediate_permission_keeps_its_personal_deny_closing_active_ones() {
    use chrono::Utc;
    use oxi_auth_core::rights::{
        Access, AssignmentRow, Confirmation, DenialCause, Holder, MemberRows, MembershipStatus,
        PersonStatus, PersonalEffect, PersonalRow, PlacePath, PlaceRow, PlaceStatus, PlaceTree,
        Question, Rights, RoleRow, Term,
    };
    use uuid::Uuid;

    let released = first().as_released();
    // Release 2 retires `b`, keeps `c implies a`, and adds `d implies c`.
    let v2 = catalog(
        vec![place("a", &[]), place("c", &["a"]), place("d", &["c"])],
        &["b"],
    )
    .with_released(&released);

    let root = Uuid::from_u128(1);
    let branch = Uuid::from_u128(2);
    let path = PlacePath::try_from(vec![root, branch]).expect("path");
    let tree = PlaceTree::new(vec![
        PlaceRow {
            path: PlacePath::of_root(root),
            status: PlaceStatus::Active,
        },
        PlaceRow {
            path: path.clone(),
            status: PlaceStatus::Active,
        },
    ])
    .expect("tree");
    let now = Utc::now();
    let rows = MemberRows {
        person_id: Uuid::from_u128(7),
        holder: Holder::Person,
        root,
        person: PersonStatus::Active,
        membership: MembershipStatus::Active,
        assignments: vec![AssignmentRow {
            id: Uuid::from_u128(10),
            role: RoleRow {
                id: Uuid::from_u128(20),
                is_owner: false,
                permissions: vec!["d".to_owned()],
            },
            place: path.clone(),
            term: Term::default(),
        }],
        personal: vec![PersonalRow {
            id: Uuid::from_u128(30),
            permission: "b".to_owned(),
            effect: PersonalEffect::Deny,
            place: path,
            term: Term::default(),
        }],
    };
    let rights = Rights::of_member(&v2, &rows, now);
    for code in ["c", "d"] {
        let Access::Denied(denial) = rights.check(
            &tree,
            Question {
                permission: code,
                place: branch,
                confirmation: Confirmation::Absent,
            },
        ) else {
            panic!("retired deny b must still close {code}");
        };
        assert!(matches!(
            denial.for_journal(),
            DenialCause::Forbidden { denied, .. } if denied == "b"
        ));
    }
    // `a` is implied by `d`, not closed by `deny b` itself? Wait: `d` is closed by `deny b`,
    // whereas a direct grant of `a` is still allowed.
    let mut with_direct_a = rows;
    with_direct_a.assignments.push(AssignmentRow {
        id: Uuid::from_u128(11),
        role: RoleRow {
            id: Uuid::from_u128(21),
            is_owner: false,
            permissions: vec!["a".to_owned()],
        },
        place: PlacePath::of_root(root),
        term: Term::default(),
    });
    let rights = Rights::of_member(&v2, &with_direct_a, now);
    assert!(matches!(
        rights.check(
            &tree,
            Question {
                permission: "a",
                place: branch,
                confirmation: Confirmation::Absent,
            },
        ),
        Access::Allowed(_)
    ));
}
