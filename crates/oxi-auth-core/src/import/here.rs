//! What the storage knows before an import.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    Changes, ImportedMembership, ImportedPerson, ImportedRole, ImportedState, MembershipTerms,
    OWNER, RoleAt, Standing, Written,
};
use crate::consent::{Document, DocumentKey};
use crate::contact::{Contact, ContactKind};
use crate::people::StoredContact;
use crate::rights::{MembershipStatus, PersonStatus};

/// A person as they are here now.
#[derive(Debug, Clone)]
pub struct PersonHere {
    pub status: PersonStatus,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    /// The record that took this one over.
    pub merged_into: Option<Uuid>,
    pub epoch: u64,
    /// `None` without a password.
    pub password_version: Option<u64>,
    pub contacts: Vec<StoredContact>,
    pub memberships: BTreeMap<Uuid, MembershipHere>,
    /// An account at an external provider signs them in.
    pub has_external_account: bool,
    /// Has an active TOTP or unrevoked passkey enrolled here.
    pub has_second_factor: bool,
    /// When the latest erasure request of this person was withdrawn via `give_back` here.
    pub given_back_at: Option<DateTime<Utc>>,
    /// Read only when the record brings consents.
    pub consents: Vec<ConsentHere>,
    /// `None` for somebody who did not come from an import.
    pub written: Option<Written>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipHere {
    pub id: Uuid,
    pub status: MembershipStatus,
    pub terms: MembershipTerms,
    /// Has a role that an import never gives: one for a time.
    pub has_own_roles: bool,
}

/// One statement in the dossier. An import knows its own by the document and the moment: a key
/// made from the number of the person would lead back to them after an erasure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentHere {
    pub document: DocumentKey,
    pub at: DateTime<Utc>,
    pub is_withdrawal: bool,
}

/// Whose an address is. A former one belongs to somebody like a proved one, and an unproved one
/// can wait for one person only.
///
/// `None` is an address that has become free: a rehearsal has to know it, the database still says
/// otherwise.
#[derive(Clone, Default)]
pub struct Owners {
    proved: HashMap<(ContactKind, String), Option<Uuid>>,
    waiting: HashMap<(ContactKind, String), Option<Uuid>>,
}

impl fmt::Debug for Owners {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Owners({} addresses)",
            self.proved.len() + self.waiting.len()
        )
    }
}

fn key_of(contact: &Contact) -> (ContactKind, String) {
    (contact.kind(), contact.key().to_owned())
}

impl Owners {
    pub fn add(&mut self, contact: &Contact, is_proved: bool, person: Uuid) {
        let owners = if is_proved {
            &mut self.proved
        } else {
            &mut self.waiting
        };
        owners.insert(key_of(contact), Some(person));
    }

    pub(super) fn proved(&self, contact: &Contact) -> Option<Uuid> {
        self.proved.get(&key_of(contact)).copied().flatten()
    }

    pub(super) fn waiting(&self, contact: &Contact) -> Option<Uuid> {
        self.waiting.get(&key_of(contact)).copied().flatten()
    }

    fn follow(&mut self, person: Uuid, here: Option<&PersonHere>, changes: &Changes) {
        let stored = here.map_or(&[][..], |here| &here.contacts);
        for contact in stored.iter().filter(|c| changes.remove.contains(&c.id)) {
            let key = key_of(&contact.contact);
            for owners in [&mut self.proved, &mut self.waiting] {
                if let Some(owner) = owners.get_mut(&key).filter(|owner| **owner == Some(person)) {
                    *owner = None;
                }
            }
        }
        for contact in stored
            .iter()
            .filter(|c| changes.prove.iter().any(|(id, _)| *id == c.id))
        {
            if let Some(owner) = self.waiting.get_mut(&key_of(&contact.contact))
                && *owner == Some(person)
            {
                *owner = None;
            }
            self.add(&contact.contact, true, person);
        }
        for new in &changes.add {
            self.add(&new.contact, new.standing != Standing::Typed, person);
        }
    }
}

/// Everything around the people of an import.
#[derive(Debug, Clone, Default)]
pub struct Surroundings {
    pub owners: Owners,
    pub organizations: HashMap<Uuid, OrganizationHere>,
    /// People a merged record may lead to: they are here and not merged themselves.
    pub staying: HashSet<Uuid>,
    pub documents: Vec<Document>,
}

impl Surroundings {
    /// Later records of the same input meet everything as it will be then.
    pub fn follow(&mut self, person: Uuid, here: Option<&PersonHere>, changes: &Changes) {
        self.owners.follow(person, here, changes);
        match changes.state {
            Some(ImportedState::Active | ImportedState::Blocked) => {
                self.staying.insert(person);
            }
            Some(
                ImportedState::Leaving { .. }
                | ImportedState::Merged { .. }
                | ImportedState::Erased,
            ) => {
                self.staying.remove(&person);
            }
            None => {}
        }
    }

    pub(super) fn document(&self, key: &DocumentKey) -> Option<&Document> {
        self.documents.iter().find(|document| document.key() == key)
    }
}

/// What a role of an import can point at.
#[derive(Debug, Clone, Default)]
pub struct OrganizationHere {
    /// Numbers of the roles that can be given, by everything they may be called.
    pub roles: HashMap<String, Uuid>,
    pub owner_role: Option<Uuid>,
    pub places: HashSet<Uuid>,
}

impl OrganizationHere {
    /// `None` when a role or a place is unknown.
    pub(super) fn terms(&self, membership: &ImportedMembership) -> Option<MembershipTerms> {
        let find = |named: &ImportedRole| {
            let role = if named.role == OWNER {
                self.owner_role
                    .filter(|_| named.place == membership.tenant_id)
            } else {
                let role = self.roles.get(&named.role).copied();
                role.filter(|role| Some(*role) != self.owner_role)
            };
            let place = self.places.get(&named.place).copied();
            role.zip(place).map(|(role, place)| RoleAt { role, place })
        };
        Some(MembershipTerms {
            suspended: membership.suspended,
            requires_second_factor: membership.requires_second_factor,
            roles: membership.roles.iter().map(find).collect::<Option<_>>()?,
        })
    }
}

/// What earlier portions of a rehearsal would have changed. The database does not know it: a
/// rehearsal writes nothing.
#[derive(Debug, Clone, Default)]
pub struct Rehearsal {
    owners: Owners,
    /// `false` for a record that would be merged or erased.
    staying: HashMap<Uuid, bool>,
    /// Permanent owner standing overlays per organization (`Some(true)` = active working owner,
    /// `Some(false)` = blocked/leaving owner who can come back, `None` = no longer permanent owner).
    org_owners: HashMap<Uuid, HashMap<Uuid, Option<bool>>>,
}

impl Rehearsal {
    /// Permanent owner standing deltas recorded by earlier portions for `organization`.
    pub fn owner_overlay(&self, organization: Uuid) -> Option<&HashMap<Uuid, Option<bool>>> {
        self.org_owners.get(&organization)
    }

    /// Record the updated permanent owner standing of `person` at `organization` during rehearsal.
    pub fn set_owner_standing(&mut self, organization: Uuid, person: Uuid, standing: Option<bool>) {
        self.org_owners
            .entry(organization)
            .or_default()
            .insert(person, standing);
    }

    pub fn follow(&mut self, person: Uuid, here: Option<&PersonHere>, changes: &Changes) {
        // An address that is only in the database becomes free as well.
        for row in here.map_or(&[][..], |here| &here.contacts) {
            let is_proved = row.verified_at.is_some();
            let owners = if is_proved {
                &self.owners.proved
            } else {
                &self.owners.waiting
            };
            if !owners.contains_key(&key_of(&row.contact)) {
                self.owners.add(&row.contact, is_proved, person);
            }
        }
        self.owners.follow(person, here, changes);
        if let Some(state) = changes.state {
            let stays = matches!(state, ImportedState::Active | ImportedState::Blocked);
            self.staying.insert(person, stays);
        }
    }
}

impl Surroundings {
    /// Put what a rehearsal knows about these records over what the database says.
    pub fn after(&mut self, rehearsal: &Rehearsal, records: &[&ImportedPerson]) {
        for record in records {
            for contact in &record.contacts {
                let key = key_of(&contact.contact);
                if let Some(owner) = rehearsal.owners.proved.get(&key) {
                    self.owners.proved.insert(key.clone(), *owner);
                }
                if let Some(owner) = rehearsal.owners.waiting.get(&key) {
                    self.owners.waiting.insert(key, *owner);
                }
            }
            if let ImportedState::Merged { into } = record.state {
                match rehearsal.staying.get(&into) {
                    Some(true) => self.staying.insert(into),
                    Some(false) => self.staying.remove(&into),
                    None => continue,
                };
            }
        }
    }
}
