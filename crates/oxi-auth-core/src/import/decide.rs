//! The decision about one person. It reads nothing and writes nothing, so a rehearsal and an import
//! say the same.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, SubsecRound, Utc};
use uuid::Uuid;

use super::written::{WrittenContact, WrittenPassword};
use super::{
    ImportKey, ImportRefusal, ImportResult, ImportedContact, ImportedName, ImportedPassword,
    ImportedPerson, ImportedState, MembershipHere, MembershipTerms, Note, Part, PersonHere,
    SignInOutlook, Standing, Surroundings, Written,
};
use crate::code::Code;
use crate::consent::{DocumentKey, Statement};
use crate::contact::{Contact, ContactKind};
use crate::people::{EntranceUse, StoredContact};
use crate::rights::{MembershipStatus, PersonStatus};

/// What to write for one person, and what to answer.
#[derive(Debug, Clone)]
pub struct Decision {
    pub result: ImportResult,
    pub changes: Changes,
    /// To be stored next to the person. `None` when nothing about it changes.
    pub written: Option<Written>,
    pub kept: BTreeSet<Part>,
    pub left_out: Vec<Note>,
    pub outlook: SignInOutlook,
}

/// Only what differs from what is here. For a new person that is everything.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// The new state, when it is another one.
    pub state: Option<ImportedState>,
    /// The inner `None` takes the value away.
    pub name: Option<Option<ImportedName>>,
    pub locale: Option<Option<String>>,
    /// Every session of the person ends: a new password, or a block.
    pub signs_out: bool,
    pub password: Option<PasswordChange>,
    /// In this order: what goes away, what becomes proved, what is new, the main ones.
    pub remove: Vec<Uuid>,
    pub prove: Vec<(Uuid, DateTime<Utc>)>,
    pub add: Vec<ContactToAdd>,
    pub main: Vec<Contact>,
    pub memberships: Vec<MembershipChange>,
    pub consents: Vec<ConsentToAdd>,
}

impl Changes {
    fn is_empty(&self) -> bool {
        self.state.is_none()
            && self.name.is_none()
            && self.locale.is_none()
            && self.password.is_none()
            && self.remove.is_empty()
            && self.prove.is_empty()
            && self.add.is_empty()
            && self.main.is_empty()
            && self.memberships.is_empty()
            && self.consents.is_empty()
    }

    /// Organizations whose rights change, so their queues come first.
    pub fn touches_rights(&self) -> bool {
        self.state.is_some() || !self.memberships.is_empty()
    }
}

#[derive(Debug, Clone)]
pub enum PasswordChange {
    Set {
        password: ImportedPassword,
        /// It only grows.
        version: u64,
    },
    /// The older system has taken it away.
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactToAdd {
    pub contact: Contact,
    /// A typed one waits for the person to prove it, see [`EntranceUse::AwaitsProof`].
    pub standing: Standing,
}

/// It counts as said before there was an account here. So a consent the person has withdrawn here
/// since stays withdrawn: the moment decides and not the order of writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentToAdd {
    pub document: DocumentKey,
    pub at: DateTime<Utc>,
    pub method: Code,
    pub statement: Statement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipChange {
    pub tenant_id: Uuid,
    /// The membership that is here already, also one that has ended.
    pub here: Option<Uuid>,
    /// `None` ends it.
    pub terms: Option<MembershipTerms>,
}

/// Which of the three values wins.
enum Settled {
    Same,
    Take,
    Keep,
}

fn settle<T: PartialEq + ?Sized>(is_same_here: bool, was: &T, here: &T) -> Settled {
    if is_same_here {
        Settled::Same
    } else if was == here {
        Settled::Take
    } else {
        Settled::Keep
    }
}

/// Compare what comes with what the last import wrote and with what is here.
pub fn decide(
    key: &ImportKey,
    person: &ImportedPerson,
    here: Option<&PersonHere>,
    around: &Surroundings,
) -> Result<Decision, ImportRefusal> {
    let incoming_state = match person.state {
        ImportedState::Leaving { asked_at, until } => {
            if until < asked_at {
                return Err(ImportRefusal::ReturnBeforeRequest);
            }
            ImportedState::Leaving {
                asked_at: asked_at.trunc_subsecs(6),
                until: until.trunc_subsecs(6),
            }
        }
        other => other,
    };
    let before = match here {
        None => None,
        Some(here) => {
            let written = here.written.as_ref().ok_or(ImportRefusal::NumberTaken)?;
            if written.key != key.id() {
                return Err(ImportRefusal::AnotherSalt);
            }
            Some((here, written))
        }
    };
    if incoming_state == ImportedState::Erased {
        return erased(key, before);
    }
    // Merged, leaving, or erased here: nothing of the older system touches the record any more.
    if let Some((here, last)) = before
        && !is_open_to_import(here, last)
    {
        let repeated_leaving = here.status == PersonStatus::Leaving
            && matches!(incoming_state, ImportedState::Leaving { .. })
            && last.state == incoming_state;
        let kept = if repeated_leaving {
            BTreeSet::new()
        } else {
            BTreeSet::from([Part::State])
        };
        return Ok(Decision {
            result: ImportResult::Unchanged,
            changes: Changes::default(),
            written: None,
            kept,
            left_out: person.left_out.clone(),
            outlook: match here.status {
                PersonStatus::Merged => SignInOutlook::Merged,
                PersonStatus::Leaving | PersonStatus::Erased => SignInOutlook::Erased,
                _ => SignInOutlook::Blocked,
            },
        });
    }
    let ImportedState::Merged { into } = incoming_state else {
        return Room::new(key, person, incoming_state, before, around).decide();
    };
    if into == person.id || !around.staying.contains(&into) {
        return Err(ImportRefusal::UnknownPerson { person: into });
    }
    let without_data = ImportedPerson::without_data(person.id, incoming_state);
    let decision = Room::new(key, &without_data, incoming_state, before, around).decide()?;
    // Whatever the person got or changed here would be lost with the record.
    let has_own = before.is_some_and(|(here, _)| {
        let leaves = |id: &Uuid| decision.changes.remove.contains(id);
        let ends = |id: Uuid| {
            decision
                .changes
                .memberships
                .iter()
                .any(|m| m.here == Some(id))
        };
        let is_over = |m: &MembershipHere| m.status == MembershipStatus::Ended;
        here.has_external_account
            || here.has_second_factor
            || here.contacts.iter().any(|contact| !leaves(&contact.id))
            || here
                .memberships
                .values()
                .any(|m| !is_over(m) && !ends(m.id))
    });
    if has_own || !decision.kept.is_empty() {
        return Err(ImportRefusal::MergeHere);
    }
    Ok(decision)
}

/// Active, blocked, or merged by an import and left alone since.
fn is_open_to_import(here: &PersonHere, last: &Written) -> bool {
    match state_now(here) {
        Some(ImportedState::Merged { .. }) => state_now(here) == Some(last.state),
        now => now.is_some(),
    }
}

/// `None` for a state an import never writes over.
fn state_now(here: &PersonHere) -> Option<ImportedState> {
    match (here.status, here.merged_into) {
        (PersonStatus::Active, _) => Some(ImportedState::Active),
        (PersonStatus::Blocked, _) => Some(ImportedState::Blocked),
        (PersonStatus::Merged, Some(into)) => Some(ImportedState::Merged { into }),
        _ => None,
    }
}

fn erased(
    key: &ImportKey,
    before: Option<(&PersonHere, &Written)>,
) -> Result<Decision, ImportRefusal> {
    let (result, state, written) = match before {
        None => (
            ImportResult::Created,
            Some(ImportedState::Erased),
            Some(Written {
                key: key.id().to_owned(),
                state: ImportedState::Erased,
                name: None,
                locale: None,
                password: None,
                contacts: BTreeMap::new(),
                main: BTreeMap::new(),
                memberships: BTreeMap::new(),
                epoch: 1,
            }),
        ),
        Some((here, _)) if here.status == PersonStatus::Erased => {
            (ImportResult::Unchanged, None, None)
        }
        Some(_) => return Err(ImportRefusal::EraseHere),
    };
    Ok(Decision {
        result,
        changes: Changes {
            state,
            ..Changes::default()
        },
        written,
        kept: BTreeSet::new(),
        left_out: Vec::new(),
        outlook: SignInOutlook::Erased,
    })
}

/// One decision while it is being made.
struct Room<'a> {
    key: &'a ImportKey,
    person: &'a ImportedPerson,
    incoming_state: ImportedState,
    before: Option<(&'a PersonHere, &'a Written)>,
    around: &'a Surroundings,
    changes: Changes,
    kept: BTreeSet<Part>,
    left_out: Vec<Note>,
}

/// Addresses as they will be: what is remembered about them, and what they open.
#[derive(Default)]
struct Addresses {
    written: BTreeMap<String, WrittenContact>,
    main: BTreeMap<String, String>,
    has_proved: bool,
    has_waiting: bool,
}

impl<'a> Room<'a> {
    fn new(
        key: &'a ImportKey,
        person: &'a ImportedPerson,
        incoming_state: ImportedState,
        before: Option<(&'a PersonHere, &'a Written)>,
        around: &'a Surroundings,
    ) -> Self {
        Self {
            key,
            person,
            incoming_state,
            before,
            around,
            changes: Changes::default(),
            kept: BTreeSet::new(),
            left_out: person.left_out.clone(),
        }
    }

    fn decide(mut self) -> Result<Decision, ImportRefusal> {
        let (memberships, takes_part) = self.memberships()?;
        let addresses = self.contacts()?;
        self.consents()?;
        let (state, after) = self.state();
        let name = self.name();
        let locale = self.locale();
        let (password, has_password) = self.password();
        self.changes.signs_out = self.before.is_some()
            && (self.changes.password.is_some()
                || self
                    .changes
                    .state
                    .is_some_and(|state| state != ImportedState::Active));

        let has_external = self
            .before
            .is_some_and(|(here, _)| here.has_external_account);
        let outlook = if after == ImportedState::Blocked {
            SignInOutlook::Blocked
        } else if matches!(after, ImportedState::Leaving { .. }) {
            SignInOutlook::Erased
        } else if after != ImportedState::Active {
            SignInOutlook::Merged
        } else if !takes_part {
            SignInOutlook::NoMembership
        } else if addresses.has_proved && has_password {
            SignInOutlook::Password
        } else if addresses.has_proved || has_external {
            SignInOutlook::CodeOnly
        } else if addresses.has_waiting && has_password {
            SignInOutlook::PasswordAndProof
        } else {
            SignInOutlook::NeedsHelp
        };

        let written = Written {
            key: self.key.id().to_owned(),
            state,
            name,
            locale,
            password,
            contacts: addresses.written,
            main: addresses.main,
            memberships,
            epoch: self.epoch(),
        };
        let result = match self.before {
            None => ImportResult::Created,
            Some(_) if self.changes.is_empty() => ImportResult::Unchanged,
            Some(_) => ImportResult::Updated,
        };
        let is_known = self.before.is_some_and(|(_, last)| *last == written);
        Ok(Decision {
            result,
            changes: self.changes,
            written: (!is_known).then_some(written),
            kept: self.kept,
            left_out: self.left_out,
            outlook,
        })
    }

    /// Our own sign-out moves the mark along. A sign-out of somebody else here stays visible.
    fn epoch(&self) -> u64 {
        match self.before {
            None => {
                1 + u64::from(matches!(
                    self.changes.state,
                    Some(ImportedState::Leaving { .. })
                ))
            }
            Some((here, last)) if here.epoch == last.epoch => {
                here.epoch + u64::from(self.changes.signs_out)
            }
            Some((_, last)) => last.epoch,
        }
    }

    /// What is remembered, and the state as it will be.
    fn state(&mut self) -> (ImportedState, ImportedState) {
        let new = self.incoming_state;
        let now = self.before.and_then(|(here, _)| state_now(here));
        let (Some((here, last)), Some(now)) = (self.before, now) else {
            self.changes.state = Some(new);
            return (new, new);
        };
        if let ImportedState::Leaving { asked_at, .. } = new
            && here.given_back_at.is_some_and(|at| at >= asked_at)
        {
            self.kept.insert(Part::State);
            return (last.state, now);
        }
        match settle(new == now, &last.state, &now) {
            // Blocked in both systems, here by somebody of our own: when the older system lifts its
            // block, ours stays. So the last import is remembered as it was.
            Settled::Same => (last.state, now),
            Settled::Take => {
                self.changes.state = Some(new);
                (new, new)
            }
            Settled::Keep => {
                self.kept.insert(Part::State);
                (last.state, now)
            }
        }
    }

    fn name(&mut self) -> Option<String> {
        let new = self.person.display_name.as_ref().map(|name| &name.0);
        let digest = |name: &String| self.key.name(self.person.id, name);
        let Some((here, last)) = self.before else {
            self.changes.name = Some(self.person.display_name.clone());
            return new.map(digest);
        };
        let now = here.display_name.as_ref();
        match settle(new == now, &last.name, &now.map(digest)) {
            Settled::Same => new.map(digest),
            Settled::Take => {
                let written = new.map(digest);
                self.changes.name = Some(self.person.display_name.clone());
                written
            }
            Settled::Keep => {
                self.kept.insert(Part::Name);
                last.name.clone()
            }
        }
    }

    fn locale(&mut self) -> Option<String> {
        let new = &self.person.locale;
        let Some((here, last)) = self.before else {
            self.changes.locale = Some(new.clone());
            return new.clone();
        };
        match settle(*new == here.locale, &last.locale, &here.locale) {
            Settled::Same => new.clone(),
            Settled::Take => {
                self.changes.locale = Some(new.clone());
                new.clone()
            }
            Settled::Keep => {
                self.kept.insert(Part::Locale);
                last.locale.clone()
            }
        }
    }

    /// What is remembered about the password, and whether there is one afterwards.
    fn password(&mut self) -> (Option<WrittenPassword>, bool) {
        let new = self.person.password.as_ref();
        let digest = new.map(|new| {
            self.key
                .password(self.person.id, new.marked(), self.person.password_version)
        });
        let last = self.before.and_then(|(_, last)| last.password.as_ref());
        let version = self.before.and_then(|(here, _)| here.password_version);
        if version != last.map(|last| last.version) {
            self.kept.insert(Part::Password);
            return (last.cloned(), version.is_some());
        }
        if digest.as_deref() == last.map(|last| last.digest.as_str()) {
            return (last.cloned(), version.is_some());
        }
        let Some((password, digest)) = new.zip(digest) else {
            self.changes.password = Some(PasswordChange::Remove);
            return (None, false);
        };
        let next = version.unwrap_or(0) + 1;
        let given = self.person.password_version.unwrap_or(next);
        let version = given.max(next);
        self.changes.password = Some(PasswordChange::Set {
            password: password.clone(),
            version,
        });
        (Some(WrittenPassword { digest, version }), true)
    }

    /// The terms to remember, and whether the person takes part anywhere.
    fn memberships(&mut self) -> Result<(BTreeMap<Uuid, MembershipTerms>, bool), ImportRefusal> {
        let mut new = BTreeMap::new();
        for membership in &self.person.memberships {
            let organization = membership.tenant_id;
            let known = self
                .around
                .organizations
                .get(&organization)
                .ok_or(ImportRefusal::UnknownOrganization { organization })?;
            let terms = known
                .terms(membership)
                .ok_or(ImportRefusal::UnknownRole { organization })?;
            if new.insert(organization, terms).is_some() {
                return Err(ImportRefusal::OrganizationTwice { organization });
            }
        }
        let empty = BTreeMap::new();
        let (here, last) = self.before.map_or((None, &empty), |(here, last)| {
            (Some(&here.memberships), &last.memberships)
        });
        let find = |organization: &Uuid| here.and_then(|here| here.get(organization));
        let everywhere: BTreeSet<Uuid> = new
            .keys()
            .chain(last.keys())
            .chain(here.into_iter().flat_map(BTreeMap::keys))
            .copied()
            .collect();

        let mut written = BTreeMap::new();
        let mut takes_part = false;
        for organization in everywhere {
            let (new, was) = (new.get(&organization), last.get(&organization));
            let stored = find(&organization);
            let now = stored.and_then(terms_now);
            // Somebody let the person in here, and the older system has never heard of it.
            let is_ours = new.is_none() && was.is_none();
            let is_same = is_ours || (new == now && !has_own_roles(stored));
            let after = match settle(is_same, &was, &now) {
                Settled::Take if has_own_roles(stored) => {
                    self.kept.insert(Part::Memberships);
                    remember(&mut written, organization, was);
                    now
                }
                Settled::Same => {
                    remember(&mut written, organization, new);
                    now
                }
                Settled::Take => {
                    self.changes.memberships.push(MembershipChange {
                        tenant_id: organization,
                        here: stored.map(|stored| stored.id),
                        terms: new.cloned(),
                    });
                    remember(&mut written, organization, new);
                    new
                }
                Settled::Keep => {
                    self.kept.insert(Part::Memberships);
                    remember(&mut written, organization, was);
                    now
                }
            };
            takes_part |= after.is_some_and(|terms| !terms.suspended)
                && stored.is_none_or(|stored| stored.status != MembershipStatus::Unrecognized);
        }
        Ok((written, takes_part))
    }

    fn contacts(&mut self) -> Result<Addresses, ImportRefusal> {
        let id = self.person.id;
        let new = without_repeats(&self.person.contacts);
        let empty = BTreeMap::new();
        let (stored, last) = self.before.map_or((&[][..], &empty), |(here, last)| {
            (&here.contacts[..], &last.contacts)
        });
        let mut after = Addresses::default();
        // Addresses the main one can be taken from, in the order of the older system.
        let mut proved: Vec<&Contact> = Vec::new();

        for ImportedContact { contact, standing } in &new {
            let digest = self.key.contact(id, contact);
            let was = last.get(&digest).copied();
            let row = find_row(stored, contact);
            if row.is_none() && was.is_some() {
                // Removed here since the last import.
                self.kept.insert(Part::Contacts);
                remember(&mut after.written, digest, was.as_ref());
                continue;
            }
            let owner = self
                .around
                .owners
                .proved(contact)
                .filter(|owner| *owner != id);
            if let Some(person) = owner {
                if matches!(standing, Standing::Proved { .. }) {
                    return Err(ImportRefusal::AddressTaken { person });
                }
                self.left_out.push(Note::AddressOfAnother { person });
                // A row that waits here stays: it opens nothing any more.
                if row.is_some() {
                    remember(&mut after.written, digest, was.as_ref());
                }
                continue;
            }
            let now = row.and_then(standing_now);
            let is_as_left = was.is_some() && now == was;
            let new = WrittenContact::from(standing);
            // What is here afterwards.
            let result = match (row, standing) {
                (None, Standing::Typed) => {
                    let first = self.around.owners.waiting(contact).filter(|p| *p != id);
                    if let Some(person) = first {
                        self.left_out.push(Note::AddressOfAnother { person });
                        continue;
                    }
                    self.add(contact, *standing)
                }
                (None, _) => self.add(contact, *standing),
                (Some(_), _) if now == Some(new) => Some(new),
                (Some(row), Standing::Proved { at }) if now == Some(WrittenContact::Typed) => {
                    self.changes.prove.push((row.id, *at));
                    Some(new)
                }
                // A merge in the older system, or its undoing.
                (Some(row), Standing::Proved { .. } | Standing::Former { .. }) if is_as_left => {
                    self.changes.remove.push(row.id);
                    self.add(contact, *standing)
                }
                // Proved here, whatever the older system still thinks of it.
                (Some(_), Standing::Typed) => now,
                (Some(_), _) => {
                    self.kept.insert(Part::Contacts);
                    now
                }
            };
            let is_taken = result == Some(new);
            remember(
                &mut after.written,
                digest,
                if is_taken { Some(&new) } else { was.as_ref() },
            );
            match result {
                Some(WrittenContact::Proved) => proved.push(contact),
                Some(WrittenContact::Typed) => {
                    after.has_waiting |=
                        row.is_none_or(|row| row.used_for == EntranceUse::AwaitsProof);
                }
                _ => {}
            }
        }

        let is_new = |contact: &Contact| new.iter().any(|new| new.contact == *contact);
        for row in stored.iter().filter(|row| !is_new(&row.contact)) {
            let digest = self.key.contact(id, &row.contact);
            let was = last.get(&digest).copied();
            let now = standing_now(row);
            if was.is_some() && now == was {
                self.changes.remove.push(row.id);
                continue;
            }
            if was.is_some() {
                // The person has proved it here since.
                self.kept.insert(Part::Contacts);
                remember(&mut after.written, digest, was.as_ref());
            }
            after.has_proved |= now == Some(WrittenContact::Proved);
        }
        after.has_proved |= !proved.is_empty();
        self.main_addresses(stored, &proved, &mut after);
        Ok(after)
    }

    fn add(&mut self, contact: &Contact, standing: Standing) -> Option<WrittenContact> {
        self.changes.add.push(ContactToAdd {
            contact: contact.clone(),
            standing,
        });
        Some((&standing).into())
    }

    /// Consents are only added: what was said stays said.
    fn consents(&mut self) -> Result<(), ImportRefusal> {
        let known = self.before.map_or(&[][..], |(here, _)| &here.consents);
        let mut added = Vec::new();
        for consent in &self.person.consents {
            // The database keeps microseconds, and the moment is compared with it.
            let accepted_at = consent.accepted_at.trunc_subsecs(6);
            let withdrawn_at = consent.withdrawn_at.map(|at| at.trunc_subsecs(6));
            let version = self
                .around
                .document(&consent.document)
                .and_then(|document| document.labelled(&consent.version))
                .ok_or(ImportRefusal::UnknownDocument)?;
            let accepted = version
                .accepted_at(&consent.language, accepted_at)
                .ok_or(ImportRefusal::UnknownDocument)?;
            let withdrawn = withdrawn_at.map(|at| (at, Statement::Withdrawn));
            for (at, statement) in [(accepted_at, accepted)].into_iter().chain(withdrawn) {
                let is_withdrawal = statement == Statement::Withdrawn;
                let is_known = known.iter().any(|known| {
                    known.document == consent.document
                        && known.at == at
                        && known.is_withdrawal == is_withdrawal
                });
                if !is_known {
                    added.push(ConsentToAdd {
                        document: consent.document.clone(),
                        at,
                        method: consent.method.clone(),
                        statement,
                    });
                }
            }
        }
        added.sort_by_key(|consent| consent.at);
        self.changes.consents = added;
        Ok(())
    }

    /// The first proved address of a kind is the main one, unless the person has chosen another.
    fn main_addresses(
        &mut self,
        stored: &[StoredContact],
        proved: &[&Contact],
        after: &mut Addresses,
    ) {
        let id = self.person.id;
        for kind in [ContactKind::Email, ContactKind::Phone] {
            let new = proved
                .iter()
                .copied()
                .find(|contact| contact.kind() == kind);
            let row = stored
                .iter()
                .find(|row| row.is_primary && row.contact.kind() == kind);
            let now = row.map(|row| &row.contact);
            let is_leaving = row.is_some_and(|row| self.changes.remove.contains(&row.id));
            let last = self
                .before
                .and_then(|(_, last)| last.main.get(kind.as_str()));
            let digest = |contact: &Contact| self.key.contact(id, contact);
            let was_chosen_here = now.map(digest).as_ref() != last;
            let main = if new == now {
                new.map(digest)
            } else if was_chosen_here && now.is_some() && !is_leaving {
                self.kept.insert(Part::Contacts);
                last.cloned()
            } else {
                if let Some(new) = new {
                    self.changes.main.push(new.clone());
                }
                new.map(digest)
            };
            if let Some(main) = main {
                after.main.insert(kind.as_str().to_owned(), main);
            }
        }
    }
}

fn has_own_roles(membership: Option<&MembershipHere>) -> bool {
    membership.is_some_and(|m| m.has_own_roles && m.status != MembershipStatus::Ended)
}

fn remember<K: Ord, V: Clone>(written: &mut BTreeMap<K, V>, key: K, value: Option<&V>) {
    if let Some(value) = value {
        written.insert(key, value.clone());
    }
}

/// `None` for a membership that has ended.
fn terms_now(membership: &MembershipHere) -> Option<&MembershipTerms> {
    (membership.status != MembershipStatus::Ended).then_some(&membership.terms)
}

/// `None` for a use only a newer version knows.
fn standing_now(row: &StoredContact) -> Option<WrittenContact> {
    match row.used_for {
        EntranceUse::Former => Some(WrittenContact::Former),
        EntranceUse::SignIn if row.verified_at.is_some() => Some(WrittenContact::Proved),
        EntranceUse::SignIn | EntranceUse::AwaitsProof => Some(WrittenContact::Typed),
        EntranceUse::Unrecognized => None,
    }
}

/// One address in two spellings is one address. The better standing counts.
fn without_repeats(contacts: &[ImportedContact]) -> Vec<ImportedContact> {
    let mut once: Vec<ImportedContact> = Vec::with_capacity(contacts.len());
    for new in contacts {
        match once.iter_mut().find(|known| known.contact == new.contact) {
            Some(known) => {
                let signs_in =
                    |contact: &ImportedContact| matches!(contact.standing, Standing::Proved { .. });
                if !signs_in(known) && (signs_in(new) || known.standing == Standing::Typed) {
                    known.standing = new.standing;
                }
            }
            None => once.push(new.clone()),
        }
    }
    once
}

/// The row that signs in or may do so later comes before a former one with the same address.
fn find_row<'s>(stored: &'s [StoredContact], contact: &Contact) -> Option<&'s StoredContact> {
    stored
        .iter()
        .filter(|row| row.contact == *contact)
        .min_by_key(|row| row.used_for == EntranceUse::Former)
}
