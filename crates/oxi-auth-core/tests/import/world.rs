//! A storage in memory that does exactly what a decision says.

use std::collections::BTreeMap;

use chrono::{DateTime, TimeZone, Utc};
use oxi_auth_core::SecretString;
use oxi_auth_core::consent::Statement;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::import::{
    ConsentHere, Decision, ImportKey, ImportRefusal, ImportedContact, ImportedMembership,
    ImportedName, ImportedPassword, ImportedPerson, ImportedRole, ImportedState, MembershipHere,
    OrganizationHere, PasswordChange, PersonHere, Standing, Surroundings, decide,
};
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::rights::{MembershipStatus, PersonStatus};
use uuid::Uuid;

pub const HASHES: [&str; 3] = [
    "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=65536,t=3,p=4$AQAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=65536,t=3,p=4$AgAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
];

pub fn day(number: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2021, 3, number, 9, 0, 0).unwrap()
}

pub fn email(name: &str) -> Contact {
    Email::parse(&format!("{name}@example.org")).unwrap().into()
}

pub fn proved(name: &str) -> ImportedContact {
    ImportedContact {
        contact: email(name),
        standing: Standing::Proved { at: day(1) },
    }
}

pub fn typed(name: &str) -> ImportedContact {
    ImportedContact {
        contact: email(name),
        standing: Standing::Typed,
    }
}

pub fn former(name: &str) -> ImportedContact {
    ImportedContact {
        contact: email(name),
        standing: Standing::Former { proved_at: day(1) },
    }
}

pub fn key(salt: &str) -> ImportKey {
    ImportKey::new(&SecretString::new(salt)).unwrap()
}

pub struct World {
    pub people: BTreeMap<Uuid, PersonHere>,
    pub around: Surroundings,
    pub key: ImportKey,
    pub organization: Uuid,
    pub branch: Uuid,
}

impl World {
    pub fn new() -> Self {
        let (organization, branch) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut around = Surroundings::default();
        around.organizations.insert(
            organization,
            OrganizationHere {
                roles: [("mechanic", 11), ("manager", 12)]
                    .map(|(code, id)| (code.to_owned(), Uuid::from_u128(id)))
                    .into(),
                owner_role: Some(Uuid::from_u128(10)),
                places: [organization, branch].into(),
            },
        );
        Self {
            people: BTreeMap::new(),
            around,
            key: key("salt of the server"),
            organization,
            branch,
        }
    }

    /// Somebody of the older system with one proved address, a password, and a role.
    pub fn record(&self, number: u128, name: &str) -> ImportedPerson {
        ImportedPerson {
            id: Uuid::from_u128(1000 + number),
            state: ImportedState::Active,
            display_name: Some(ImportedName(name.to_owned())),
            locale: Some("en".to_owned()),
            created_at: day(1),
            contacts: vec![proved(name)],
            password: ImportedPassword::from_hash(HASHES[0]),
            password_version: None,
            memberships: vec![self.member("mechanic")],
            consents: Vec::new(),
            left_out: Vec::new(),
        }
    }

    pub fn member(&self, role: &str) -> ImportedMembership {
        ImportedMembership {
            tenant_id: self.organization,
            suspended: false,
            requires_second_factor: false,
            roles: vec![ImportedRole {
                role: role.to_owned(),
                place: self.branch,
            }],
        }
    }

    pub fn decide(&self, person: &ImportedPerson) -> Result<Decision, ImportRefusal> {
        decide(&self.key, person, self.people.get(&person.id), &self.around)
    }

    /// Decide and write.
    pub fn import(&mut self, person: &ImportedPerson) -> Result<Decision, ImportRefusal> {
        let decision = self.decide(person)?;
        self.write(person.id, &decision);
        Ok(decision)
    }

    fn write(&mut self, id: Uuid, decision: &Decision) {
        let changes = &decision.changes;
        self.around.follow(id, self.people.get(&id), changes);
        let here = self.people.entry(id).or_insert_with(|| PersonHere {
            status: PersonStatus::Active,
            display_name: None,
            locale: None,
            merged_into: None,
            epoch: 1,
            password_version: None,
            contacts: Vec::new(),
            memberships: BTreeMap::new(),
            has_external_account: false,
            has_second_factor: false,
            given_back_at: None,
            consents: Vec::new(),
            written: None,
        });
        let was_new = here.written.is_none();
        if let Some(state) = changes.state {
            here.merged_into = None;
            here.status = match state {
                ImportedState::Merged { into } => {
                    here.merged_into = Some(into);
                    PersonStatus::Merged
                }
                ImportedState::Active => PersonStatus::Active,
                ImportedState::Blocked => PersonStatus::Blocked,
                ImportedState::Leaving { .. } => {
                    if was_new {
                        here.epoch += 1;
                    }
                    PersonStatus::Leaving
                }
                ImportedState::Erased => PersonStatus::Erased,
            };
        }
        if let Some(name) = &changes.name {
            here.display_name = name.clone().map(|name| name.0);
        }
        if let Some(locale) = &changes.locale {
            here.locale.clone_from(locale);
        }
        here.epoch += u64::from(changes.signs_out);
        match &changes.password {
            Some(PasswordChange::Set { version, .. }) => {
                assert!(here.password_version.is_none_or(|now| now < *version));
                here.password_version = Some(*version);
            }
            Some(PasswordChange::Remove) => here.password_version = None,
            None => {}
        }
        here.contacts
            .retain(|row| !changes.remove.contains(&row.id));
        for (row, at) in &changes.prove {
            let row = here.contacts.iter_mut().find(|c| c.id == *row).unwrap();
            row.verified_at = Some(*at);
            row.used_for = EntranceUse::SignIn;
        }
        for new in &changes.add {
            here.contacts.push(StoredContact {
                id: Uuid::now_v7(),
                person_id: id,
                contact: new.contact.clone(),
                verified_at: match new.standing {
                    Standing::Proved { at } | Standing::Former { proved_at: at } => Some(at),
                    Standing::Typed => None,
                },
                is_primary: false,
                used_for: match new.standing {
                    Standing::Proved { .. } => EntranceUse::SignIn,
                    Standing::Former { .. } => EntranceUse::Former,
                    Standing::Typed => EntranceUse::AwaitsProof,
                },
                leaves_at: None,
            });
        }
        for main in &changes.main {
            for row in &mut here.contacts {
                if row.contact.kind() == main.kind() {
                    row.is_primary = row.contact == *main;
                }
            }
        }
        for change in &changes.memberships {
            let known = here.memberships.get(&change.tenant_id);
            assert_eq!(known.map(|known| known.id), change.here);
            let status = match &change.terms {
                None => MembershipStatus::Ended,
                Some(terms) if terms.suspended => MembershipStatus::Suspended,
                Some(_) => MembershipStatus::Active,
            };
            here.memberships.insert(
                change.tenant_id,
                MembershipHere {
                    id: change.here.unwrap_or_else(Uuid::now_v7),
                    status,
                    terms: change.terms.clone().unwrap_or_default(),
                    has_own_roles: false,
                },
            );
        }
        here.consents
            .extend(changes.consents.iter().map(|new| ConsentHere {
                document: new.document.clone(),
                at: new.at,
                is_withdrawal: new.statement == Statement::Withdrawn,
            }));
        if let Some(written) = &decision.written {
            here.written = Some(written.clone());
        }
    }

    pub fn here(&mut self, person: &ImportedPerson) -> &mut PersonHere {
        self.people.get_mut(&person.id).unwrap()
    }

    /// The person removes an address in this system.
    pub fn forget(&mut self, person: &ImportedPerson, name: &str) {
        self.here(person)
            .contacts
            .retain(|row| row.contact != email(name));
        self.refresh_owners();
    }

    /// The person proves an address here, a new one or one that waits.
    pub fn prove(&mut self, person: &ImportedPerson, name: &str) {
        let id = person.id;
        let here = self.here(person);
        here.contacts.retain(|row| row.contact != email(name));
        let is_primary = !here.contacts.iter().any(|row| row.is_primary);
        here.contacts.push(StoredContact {
            id: Uuid::now_v7(),
            person_id: id,
            contact: email(name),
            verified_at: Some(day(20)),
            is_primary,
            used_for: EntranceUse::SignIn,
            leaves_at: None,
        });
        self.refresh_owners();
    }

    fn refresh_owners(&mut self) {
        self.around.owners = Default::default();
        for (id, here) in &self.people {
            for row in &here.contacts {
                let is_proved = row.verified_at.is_some();
                self.around.owners.add(&row.contact, is_proved, *id);
            }
        }
    }

    /// `*` stands at the main address, `?` at one that waits for its proof, `-` at a former one.
    pub fn addresses(&mut self, person: &ImportedPerson) -> Vec<String> {
        let show = |row: &StoredContact| {
            let name = row.contact.key().split('@').next().unwrap();
            let main = if row.is_primary { "*" } else { "" };
            let waits = if row.verified_at.is_none() { "?" } else { "" };
            let former = if row.used_for == EntranceUse::Former {
                "-"
            } else {
                ""
            };
            format!("{name}{main}{waits}{former}")
        };
        let mut all: Vec<String> = self.here(person).contacts.iter().map(show).collect();
        all.sort();
        all
    }
}
