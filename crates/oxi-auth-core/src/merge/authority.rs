//! Who may merge two records and undo a merge.
//!
//! A person proves both records at once and gains nothing: everything was already theirs. An
//! administrator must be able to hand out, in every organization of both records, everything the
//! records have there: a merge changes how somebody signs in, so nobody does it to a stronger one.
//!
//! Operator repairs what nobody else can. Rules about who may give what to whom do not hold it, and
//! neither does the rule of the project. What keeps the data whole holds for it too.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::change::MergedBy;
use super::flat::Flat;
use super::record::Strength;
use super::refusal::RefusalCause;
use crate::access_key::Warning;
use crate::rights::{MemberRows, MembershipStatus, PersonStatus, Rights, leaves_no_owner_between};

/// A sign-in the person has just made for this very merge. How fresh is fresh, the session decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshProof {
    /// The record that was signed in to.
    pub record: Uuid,
    /// How strong the sign-in was. A record with a second step is proven only with it.
    pub strength: Strength,
    /// Addresses and external accounts it was made with.
    pub entrances: Vec<Uuid>,
}

/// Rights of the administrator in one organization.
#[derive(Debug, Clone)]
pub struct AdministratorIn<'a> {
    pub organization: Uuid,
    pub rights: Rights<'a>,
    /// Rows of everybody who has the owner role in this organization.
    pub owners: &'a [MemberRows],
}

/// Who asks.
#[derive(Debug, Clone, Copy)]
pub enum Authority<'a> {
    Themself {
        proofs: &'a [FreshProof],
        /// Entrances of the joined record that go on signing in. Only those proven right now: an
        /// administrator has proven nothing for the person and has no such list.
        keep_entrances: &'a [Uuid],
    },
    Administrator {
        person: Uuid,
        /// Every organization of both records, also where a membership has ended.
        organizations: &'a [AdministratorIn<'a>],
    },
    /// From inside the operator, with the key it came with.
    Operator {
        key: Uuid,
        /// For the warning that nobody owns an organization any more.
        owners: &'a [OwnersIn<'a>],
    },
}

/// Rows of everybody who has the owner role in the organization.
#[derive(Debug, Clone, Copy)]
pub struct OwnersIn<'a> {
    pub organization: Uuid,
    pub owners: &'a [MemberRows],
}

impl Authority<'_> {
    pub(super) fn merged_by(&self) -> MergedBy {
        match self {
            Self::Themself { .. } => MergedBy::Themself,
            Self::Administrator { person, .. } => MergedBy::Administrator { person: *person },
            Self::Operator { key, .. } => MergedBy::Operator { key: *key },
        }
    }

    /// The record was signed in to right now, as completely as it demands.
    pub(super) fn has_proven(&self, record: Uuid, needs: Strength) -> Result<(), RefusalCause> {
        let Self::Themself { proofs, .. } = self else {
            return Ok(());
        };
        let strongest = proofs
            .iter()
            .filter(|proof| proof.record == record)
            .map(|proof| proof.strength)
            .max();
        match strongest {
            None | Some(Strength::Closed) => Err(RefusalCause::ProofMissing { record }),
            Some(strength) if strength < needs => Err(RefusalCause::ProofTooWeak { record }),
            Some(_) => Ok(()),
        }
    }

    /// The administrator could have given `record` everything it has, wherever it has anything.
    pub(super) fn covers(&self, flat: &Flat, record: Uuid) -> Result<(), RefusalCause> {
        let Self::Administrator { person, .. } = self else {
            return Ok(());
        };
        if *person == record {
            return Err(RefusalCause::OwnRecord);
        }
        let organizations = flat.organizations_of(record);
        // Without this check anybody could merge people who are nowhere, or were once.
        if organizations
            .values()
            .all(|rows| rows.membership == MembershipStatus::Ended)
        {
            return Err(RefusalCause::OutsideAdministration { record });
        }
        for (organization, rows) in &organizations {
            let nothing = working(&MemberRows {
                assignments: Vec::new(),
                personal: Vec::new(),
                ..rows.clone()
            });
            let whole = if rows.membership == MembershipStatus::Ended {
                nothing.clone()
            } else {
                working(rows)
            };
            self.ask(*organization, |admin| {
                admin
                    .rights
                    .may_change_member(&nothing, &whole, admin.owners)
            })?;
        }
        Ok(())
    }

    /// `may_merge` in every organization of the two records.
    pub(super) fn may_merge(
        &self,
        before: &Flat,
        after: &Flat,
        kept: Uuid,
        gone: Uuid,
    ) -> Result<(), RefusalCause> {
        if !matches!(self, Self::Administrator { .. }) {
            return Ok(());
        }
        let [kept_rows, gone_rows] = [kept, gone].map(|record| before.organizations_of(record));
        let results = after.organizations_of(kept);
        for organization in names(&[&kept_rows, &gone_rows]) {
            let of = |rows: &BTreeMap<Uuid, MemberRows>, flat: &Flat, record| {
                rows.get(&organization)
                    .cloned()
                    .unwrap_or_else(|| flat.stranger(record, organization))
            };
            self.ask(organization, |admin| {
                admin.rights.may_merge(
                    &of(&kept_rows, before, kept),
                    &of(&gone_rows, before, gone),
                    &of(&results, after, kept),
                    admin.owners,
                )
            })?;
        }
        Ok(())
    }

    /// The administrator could have written both records as they become after the undo, and the
    /// undo does not take away the last owner.
    pub(super) fn may_undo(
        &self,
        before: &Flat,
        after: &Flat,
        kept: Uuid,
        gone: Uuid,
    ) -> Result<(), RefusalCause> {
        if !matches!(self, Self::Administrator { .. }) {
            return Ok(());
        }
        let was = before.organizations_of(kept);
        let [kept_rows, gone_rows] = [kept, gone].map(|record| after.organizations_of(record));
        for organization in names(&[&was, &gone_rows]) {
            let of = |rows: &BTreeMap<Uuid, MemberRows>, flat: &Flat, record| {
                rows.get(&organization)
                    .cloned()
                    .unwrap_or_else(|| flat.stranger(record, organization))
            };
            let returned = of(&gone_rows, after, gone);
            let nothing = after.stranger(gone, organization);
            self.ask(organization, |admin| {
                let mut owners = admin.owners.to_vec();
                owners.retain(|owner| owner.person_id != gone);
                admin
                    .rights
                    .may_change_member(&nothing, &returned, &owners)?;
                owners.push(returned.clone());
                admin.rights.may_change_member(
                    &of(&was, before, kept),
                    &of(&kept_rows, after, kept),
                    &owners,
                )
            })?;
        }
        Ok(())
    }

    /// Organizations that had a permanent owner in one of the two records and have none at all after
    /// the change. Others are refused before that, Operator is told.
    pub(super) fn left_without_owner(
        &self,
        before: &Flat,
        after: &Flat,
        records: [Uuid; 2],
        now: DateTime<Utc>,
    ) -> Vec<Warning> {
        let Self::Operator { owners, .. } = self else {
            return Vec::new();
        };
        let was = records.map(|record| before.organizations_of(record));
        let is = records.map(|record| after.organizations_of(record));
        names(&[&was[0], &was[1]])
            .into_iter()
            .filter_map(|organization| {
                let others: Vec<MemberRows> = owners
                    .iter()
                    .filter(|office| office.organization == organization)
                    .flat_map(|office| office.owners)
                    .filter(|owner| !records.contains(&owner.person_id))
                    .cloned()
                    .collect();
                let before_rows: Vec<&MemberRows> = was
                    .iter()
                    .filter_map(|rows| rows.get(&organization))
                    .collect();
                let after_rows: Vec<&MemberRows> = is
                    .iter()
                    .filter_map(|rows| rows.get(&organization))
                    .collect();
                leaves_no_owner_between(&before_rows, &after_rows, organization, &others, now)
                    .then_some(Warning::NoOwnerLeft { organization })
            })
            .collect()
    }

    fn ask(
        &self,
        organization: Uuid,
        question: impl FnOnce(&AdministratorIn<'_>) -> Result<(), crate::rights::Refusal>,
    ) -> Result<(), RefusalCause> {
        let Self::Administrator { organizations, .. } = self else {
            return Ok(());
        };
        let admin = organizations
            .iter()
            .find(|admin| admin.organization == organization)
            .ok_or(RefusalCause::NoRightsIn { organization })?;
        question(admin).map_err(|refusal| RefusalCause::Rights {
            organization,
            refusal,
        })
    }
}

/// The same rows as if the person and the membership worked: both can come back.
pub(super) fn working(rows: &MemberRows) -> MemberRows {
    MemberRows {
        person: PersonStatus::Active,
        membership: MembershipStatus::Active,
        ..rows.clone()
    }
}

fn names(parts: &[&BTreeMap<Uuid, MemberRows>]) -> BTreeSet<Uuid> {
    parts.iter().flat_map(|part| part.keys().copied()).collect()
}
