//! The `owner give` command for an organization that has no working owner left.

use chrono::Utc;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::contact::Email;
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    Actor, AuditStore, MembershipStore, NewPersonal, PeopleStore, RoleStore,
};
use oxi_auth_core::rights::{Confirmation, PersonalEffect, auth};
use serde_json::Value;

use crate::support::Installation;

#[tokio::test]
async fn owner_give_restores_an_organization_without_a_working_owner() {
    let site = Installation::with_alice().await;
    let bob = site
        .store
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("bob@example.test").unwrap().into(),
                    Utc::now(),
                )],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: site.tenant,
                requires_second_factor: false,
                role: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();

    // Alice is an active permanent owner, so `owner give` refuses without `--force`.
    let refused = site
        .command()
        .args(["owner", "give"])
        .args(["--tenant-id", &site.tenant.to_string()])
        .args(["--person-id", &bob.person_id.to_string()])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("--force"), "{stderr}");

    // Find Alice and put a personal deny on Bob before blocking Alice.
    let alice = site
        .store
        .find_member_by_contact(
            site.tenant,
            &Email::parse("alice@example.test").unwrap().into(),
        )
        .await
        .unwrap()
        .unwrap();
    site.store
        .set_personal(
            site.tenant,
            Actor {
                person_id: alice.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            }
            .into(),
            NewPersonal {
                membership_id: bob.membership_id,
                permission: auth::ROLES_EDIT.to_owned(),
                effect: PersonalEffect::Deny,
                place_id: site.tenant,
                expires_at: None,
                reason: Some("removed before promotion".to_owned()),
            },
        )
        .await
        .unwrap();
    site.store
        .block_person(alice.person_id, Utc::now())
        .await
        .unwrap();

    // No working owner remains: `owner give` succeeds via `--identifier`, lifts Bob's personal
    // denies, and writes `auth.ownership_given` by `system` in `audit_log`.
    let ok = site
        .command()
        .args(["owner", "give"])
        .args(["--tenant-id", &site.tenant.to_string()])
        .args(["--identifier", "bob@example.test"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "owner give failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let report: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["ownership_given"], true);
    assert_eq!(report["person_id"], bob.person_id.to_string());
    assert_eq!(report["membership_id"], bob.membership_id.to_string());

    // Bob now works as an owner and has no personal denies left.
    let held = site
        .store
        .rights_of(site.tenant, bob.person_id, vec![site.tenant], Utc::now())
        .await
        .unwrap();
    assert!(
        held.rows.assignments.iter().any(|row| row.role.is_owner),
        "bob must hold the owner role"
    );
    assert!(
        held.rows.personal.is_empty(),
        "personal denies must be lifted when granting ownership"
    );

    // Repeating for Bob fails with a conflict even with `--force`.
    let dup = site
        .command()
        .args(["owner", "give", "--force"])
        .args(["--tenant-id", &site.tenant.to_string()])
        .args(["--person-id", &bob.person_id.to_string()])
        .output()
        .unwrap();
    assert!(!dup.status.success());

    // Audit log records `auth.ownership_given` by `system`.
    let entries = site
        .store
        .read_audit(site.tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let given: Vec<_> = entries
        .into_iter()
        .filter(|entry| entry.action == "auth.ownership_given")
        .map(|entry| (entry.action, entry.actor_kind, entry.target_id))
        .collect();
    assert_eq!(
        given,
        vec![(
            "auth.ownership_given".to_owned(),
            "system".to_owned(),
            Some(bob.person_id)
        )]
    );
}
