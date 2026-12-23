//! What a catalog must refuse at start.

use oxi_auth_core::rights::{
    CatalogError, ConfirmationRule, MAX_PERMISSIONS, MODULE_PREFIX, Performer, PermissionCatalog,
    PermissionSpec, RoleTemplate, Scope, auth, module_permissions,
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

fn refusal(specs: Vec<PermissionSpec>) -> CatalogError {
    PermissionCatalog::new(specs).expect_err("a wrong catalog")
}

#[test]
fn circles_are_named() {
    let circle = |codes: &[&str]| CatalogError::Circle {
        codes: codes.iter().map(|code| (*code).to_owned()).collect(),
    };
    let own = refusal(vec![spec("a", Scope::Place, &["a"])]);
    assert_eq!(own, circle(&["a", "a"]));
    let long = refusal(vec![
        spec("start", Scope::Place, &["leaf", "a"]),
        spec("leaf", Scope::Place, &[]),
        spec("a", Scope::Place, &["b"]),
        spec("b", Scope::Place, &["leaf", "c"]),
        spec("c", Scope::Place, &["a"]),
    ]);
    assert_eq!(long, circle(&["a", "b", "c", "a"]));
}

#[test]
fn two_ways_to_the_same_permission_are_not_a_circle() {
    let diamond = vec![
        spec("top", Scope::Place, &["left", "right"]),
        spec("left", Scope::Place, &["bottom"]),
        spec("right", Scope::Place, &["bottom"]),
        spec("bottom", Scope::Organization, &[]),
    ];
    assert!(PermissionCatalog::new(diamond).is_ok());
}

#[test]
fn an_organization_permission_brings_no_place_permission() {
    let wrong = refusal(vec![
        spec("queue", Scope::Organization, &["cases"]),
        spec("cases", Scope::Place, &[]),
    ]);
    assert!(matches!(
        wrong,
        CatalogError::OrganizationImpliesPlace { .. }
    ));
}

#[test]
fn codes_are_plain_single_and_known() {
    for code in [
        "",
        "*",
        "cases:*",
        "Cases",
        "cases view",
        crate::test_text::get("permission_name"),
        "cases\n",
    ] {
        let wrong = refusal(vec![spec(code, Scope::Place, &[])]);
        assert!(matches!(wrong, CatalogError::BadCode { .. }), "{code:?}");
    }
    assert!(PermissionCatalog::new(vec![spec("loans:own-2.read", Scope::Place, &[])]).is_ok());
    let twice = refusal(vec![
        spec("a", Scope::Place, &[]),
        spec("a", Scope::Place, &[]),
    ]);
    assert!(matches!(twice, CatalogError::Duplicate { .. }));
    let unknown = refusal(vec![spec("a", Scope::Place, &["b"])]);
    assert!(matches!(unknown, CatalogError::UnknownImplied { .. }));
}

#[test]
fn the_catalog_has_a_size_and_the_last_permission_works() {
    let many = |count: usize| -> Vec<PermissionSpec> {
        (0..count)
            .map(|n| spec(&format!("p{n}"), Scope::Place, &[]))
            .collect()
    };
    assert!(matches!(
        refusal(many(MAX_PERMISSIONS + 1)),
        CatalogError::TooMany { .. }
    ));
    let mut specs = many(MAX_PERMISSIONS);
    let last = MAX_PERMISSIONS - 1;
    specs[last].confirmation = ConfirmationRule::PersonOrDelegation;
    specs[last].performers.push(Performer::Agent);
    let catalog = PermissionCatalog::new(specs).expect("a full catalog");
    let code = format!("p{last}");
    assert_eq!(
        catalog.delegation_confirmations(std::slice::from_ref(&code)),
        [code]
    );
}

#[test]
fn an_agent_gets_a_confirmed_permission_only_when_it_is_named() {
    let with = |confirmation, performers: &[Performer]| {
        PermissionCatalog::new(vec![PermissionSpec {
            confirmation,
            performers: performers.to_vec(),
            ..spec("sign", Scope::Place, &[])
        }])
    };
    let both = [Performer::Person, Performer::Agent];
    let silent = with(ConfirmationRule::Person, &both).expect_err("the agent is not named");
    assert!(matches!(silent, CatalogError::AgentNotNamed { .. }));
    let nobody = with(ConfirmationRule::PersonOrDelegation, &both[..1]).expect_err("no agent");
    assert!(matches!(
        nobody,
        CatalogError::DelegationWithoutAgent { .. }
    ));
    assert!(with(ConfirmationRule::PersonOrDelegation, &both).is_ok());
    let empty = with(ConfirmationRule::NotNeeded, &[]).expect_err("nobody may use it");
    assert!(matches!(empty, CatalogError::NoPerformers { .. }));
}

#[test]
fn delegation_tells_what_to_confirm() {
    let agent = |code: &str, implies: &[&str], confirmation| PermissionSpec {
        confirmation,
        performers: vec![Performer::Person, Performer::Agent],
        ..spec(code, Scope::Place, implies)
    };
    let catalog = PermissionCatalog::new(vec![
        agent("finish", &["sign", "secret"], ConfirmationRule::NotNeeded),
        agent("sign", &[], ConfirmationRule::PersonOrDelegation),
        agent("view", &[], ConfirmationRule::NotNeeded),
        PermissionSpec {
            confirmation: ConfirmationRule::Person,
            ..spec("secret", Scope::Place, &[])
        },
    ])
    .expect("a correct catalog");
    let ask = |codes: &[&str]| {
        let codes: Vec<String> = codes.iter().map(|code| (*code).to_owned()).collect();
        catalog.delegation_confirmations(&codes)
    };
    assert!(ask(&["view"]).is_empty());
    assert_eq!(ask(&["sign"]), ["sign"]);
    assert_eq!(
        ask(&["view", "finish"]),
        ["sign"],
        "comes along; an agent never gets `secret`"
    );
    assert_eq!(ask(&["view", "new.one"]), ["new.one"]);
}

/// Codes, scopes, and what comes with a permission. The release before reads the same rows, so a
/// line here is never changed: another meaning is another code, added at the end.
const FIXED_SINCE_0_2_0: [(&str, Scope, &[&str]); 14] = [
    ("auth.members.view", Scope::Place, &[]),
    ("auth.members.invite", Scope::Place, &[]),
    ("auth.members.manage", Scope::Organization, &[]),
    ("auth.members.recover", Scope::Organization, &[]),
    ("auth.roles.edit", Scope::Organization, &[]),
    ("auth.roles.assign", Scope::Place, &["auth.members.view"]),
    ("auth.places.manage", Scope::Place, &[]),
    ("auth.journal.view", Scope::Place, &[]),
    ("auth.agents.manage", Scope::Organization, &[]),
    ("auth.services.manage", Scope::Organization, &[]),
    ("auth.work.delegate", Scope::Place, &[]),
    ("auth.receipts.view", Scope::Place, &[]),
    ("auth.rights.ask", Scope::Organization, &[]),
    ("auth.trusted_places.manage", Scope::Organization, &[]),
];

#[test]
fn permissions_of_the_module_never_change_their_meaning() {
    let specs = module_permissions();
    let now: Vec<(&str, Scope, Vec<&str>)> = specs
        .iter()
        .map(|spec| {
            let implies = spec.implies.iter().map(String::as_str).collect();
            (spec.code.as_str(), spec.scope, implies)
        })
        .collect();
    for (code, scope, implies) in FIXED_SINCE_0_2_0 {
        assert!(
            now.contains(&(code, scope, implies.to_vec())),
            "{code} has changed: {now:?}"
        );
    }
    for spec in &specs {
        assert!(spec.code.starts_with(MODULE_PREFIX), "{}", spec.code);
        let fixed = FIXED_SINCE_0_2_0
            .iter()
            .any(|(code, _, _)| *code == spec.code);
        assert!(fixed, "add {} to the fixed list", spec.code);
        assert!(
            !spec.performers.contains(&Performer::Agent),
            "{}",
            spec.code
        );
    }
}

#[test]
fn a_project_gets_the_permissions_of_the_module_and_may_build_on_them() {
    let head = spec("branch.head", Scope::Place, &[auth::ROLES_ASSIGN]);
    let catalog = PermissionCatalog::of_project(vec![head], vec![]).expect("a catalog");
    let known = [auth::MEMBERS_VIEW, auth::RIGHTS_ASK, "branch.head"].map(str::to_owned);
    assert!(catalog.unknown(&known).is_empty());
    let reserved = |specs, retired| {
        let refused = PermissionCatalog::of_project(specs, retired).expect_err("reserved");
        assert!(
            matches!(refused, CatalogError::Reserved { .. }),
            "{refused}"
        );
    };
    reserved(vec![spec("auth.mine", Scope::Place, &[])], vec![]);
    reserved(vec![], vec![auth::ROLES_EDIT.to_owned()]);
}

#[test]
fn a_retired_code_is_known_by_name_only() {
    let project = |retired: &[&str]| {
        let retired = retired.iter().map(|code| (*code).to_owned()).collect();
        PermissionCatalog::of_project(vec![spec("cases.view", Scope::Place, &[])], retired)
    };
    let catalog = project(&["cases.print"]).expect("a catalog");
    let codes = ["cases.view", "cases.print", "new.one"].map(str::to_owned);
    assert_eq!(
        catalog.unknown(&codes),
        ["cases.print", "new.one"],
        "neither is given anew"
    );
    let wrong = |retired: &[&str]| project(retired).expect_err("wrong");
    assert!(matches!(
        wrong(&["cases.view"]),
        CatalogError::RetiredInUse { .. }
    ));
    assert!(matches!(wrong(&["a", "a"]), CatalogError::Duplicate { .. }));
    assert!(matches!(wrong(&["A b"]), CatalogError::BadCode { .. }));
    let still_used = spec("cases.edit", Scope::Place, &["cases.print"]);
    let used = PermissionCatalog::of_project(vec![still_used], vec!["cases.print".to_owned()]);
    let used = used.expect_err("a permission cannot bring a retired one");
    assert!(matches!(used, CatalogError::UnknownImplied { .. }));
}

#[test]
fn role_templates_reject_duplicates_and_more_than_512_permissions() {
    let specs: Vec<PermissionSpec> = (0..MAX_PERMISSIONS)
        .map(|n| spec(&format!("p{n}"), Scope::Place, &[]))
        .collect();
    let all_codes: Vec<String> = specs.iter().map(|s| s.code.clone()).collect();

    let catalog = PermissionCatalog::new(specs.clone()).expect("full catalog");
    let duplicate = RoleTemplate {
        code: "dup".to_owned(),
        name: "Duplicate".to_owned(),
        permissions: vec!["p0".to_owned(), "p0".to_owned()],
        version: 1,
    };
    let err = catalog
        .with_templates(vec![duplicate])
        .expect_err("duplicate permission in template must be rejected");
    assert!(
        matches!(err, CatalogError::Template { ref code, .. } if code == "dup"),
        "{err:?}"
    );

    let catalog = PermissionCatalog::new(specs.clone()).expect("full catalog");
    let mut too_many_codes = all_codes.clone();
    too_many_codes.push("p0".to_owned());
    let too_many = RoleTemplate {
        code: "huge".to_owned(),
        name: "Huge".to_owned(),
        permissions: too_many_codes,
        version: 1,
    };
    let err = catalog
        .with_templates(vec![too_many])
        .expect_err("more than 512 permissions in template must be rejected");
    assert!(
        matches!(err, CatalogError::Template { ref code, ref problem } if code == "huge" && problem.contains("512")),
        "{err:?}"
    );

    let catalog = PermissionCatalog::new(specs).expect("full catalog");
    let max_valid = RoleTemplate {
        code: "full".to_owned(),
        name: "Full".to_owned(),
        permissions: all_codes,
        version: 1,
    };
    assert!(catalog.with_templates(vec![max_valid]).is_ok());
}
