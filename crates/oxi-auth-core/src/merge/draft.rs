//! The plan of a merge and its last check under the lock.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use uuid::Uuid;

use super::authority::Authority;
use super::change::{
    Change, Closing, MERGE_RECORD_FORMAT, MembershipState, MergeRecord, MergedBy, Moved,
    PersonState, stamped,
};
use super::event::PersonsMerged;
use super::fingerprint::{Fingerprint, Lines};
use super::flat::Flat;
use super::join::{join_memberships, move_entrances, owner_without_denies, pair_memberships};
use super::narrowed::{Narrowed, narrowed};
use super::policy::{ConfirmFrom, Consent, MergeCase, MergePolicy, MergeRuling, MergeSide};
use super::record::{MergeLink, PersonRecord, joined_records};
use super::refusal::{Refusal, RefusalCause};
use crate::access_key::Warning;
use crate::rights::{PermissionCatalog, PersonStatus};

/// How many rows both records may have together: entrances, memberships, roles, personal rows.
///
/// A bigger merge is refused as a whole. It is never done in parts: a half of a merge has no undo.
pub const MAX_MERGE_ROWS: usize = 5_000;

/// How many roles and personal rows both records may have in one organization.
///
/// The rights are compared at every moment when some row ends, so the time grows as the square of
/// the rows. A thousand takes 0.2 to 0.8 seconds, five thousand would take many. All that time
/// everybody else who changes rights in the organization waits, and gives up after two seconds.
pub const MAX_ROWS_IN_ORGANIZATION: usize = 1_000;

/// How long a merge can be undone unless the project says otherwise.
pub const DEFAULT_UNDO_DAYS: i64 = 30;

/// Two records of one person and who asks to join them.
#[derive(Debug, Clone, Copy)]
pub struct MergeRequest<'a> {
    pub catalog: &'a PermissionCatalog,
    /// The record that stays.
    pub kept: &'a PersonRecord,
    /// The record that is joined into it.
    pub gone: &'a PersonRecord,
    /// The history of both records.
    pub links: &'a [MergeLink],
    pub authority: Authority<'a>,
    pub now: DateTime<Utc>,
}

/// What a merge would do. Only the calculation makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    record: MergeRecord,
    closes: Vec<Closing>,
    left: Vec<Uuid>,
    narrowed: Vec<Narrowed>,
    warnings: Vec<Warning>,
    case: MergeCase,
    fingerprint: Fingerprint,
}

/// A draft about which the project was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    draft: Draft,
    ruling: Result<MergeRuling, String>,
}

/// Numbers the storage gives to the merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeTicket {
    pub id: Uuid,
    /// Greater than the number of every earlier merge.
    pub number: u64,
    /// How long the merge can be undone.
    pub undo_for: Duration,
}

/// Everything to write in one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merge {
    /// To store, and `changes` in it to apply.
    pub record: MergeRecord,
    pub closes: Vec<Closing>,
    pub event: PersonsMerged,
    /// For Operator, whom nothing refuses: what an administrator would not have been allowed.
    pub warnings: Vec<Warning>,
}

impl Merge {
    /// Distinct organizations touched by this merge, sorted.
    pub fn organizations(&self) -> Vec<Uuid> {
        organizations_in(&self.record)
    }
}

fn organizations_in(record: &MergeRecord) -> Vec<Uuid> {
    let mut orgs: BTreeSet<Uuid> = record
        .changes
        .iter()
        .filter_map(Change::organization)
        .collect();
    orgs.extend(record.shared.iter().map(|shared| shared.organization));
    orgs.into_iter().collect()
}

/// Why a plan somebody agreed to is not carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsettled {
    /// The data changed. Here is the plan as it is now, to be shown again.
    Outdated(Box<Draft>),
    NeedsConfirmation(ConfirmFrom),
    RefusedByRule {
        rule: String,
        reason: String,
    },
    /// The rule of the project could not answer. The text goes to the journal.
    RuleFailed {
        error: String,
    },
}

impl Draft {
    /// The plan of the merge, or why it is not possible.
    pub fn new(request: &MergeRequest<'_>) -> Result<Self, Refusal> {
        Ok(plan(request)?)
    }

    pub fn kept(&self) -> Uuid {
        self.record.kept
    }

    pub fn gone(&self) -> Uuid {
        self.record.gone
    }

    /// The state the person will have, for the screen.
    pub fn status(&self) -> PersonStatus {
        let blocked = self.record.changes.iter().any(|change| {
            matches!(change, Change::PersonStatus { person, status, .. }
                if *person == self.record.kept && status.after == PersonState::Blocked)
        });
        if blocked {
            PersonStatus::Blocked
        } else {
            PersonStatus::Active
        }
    }

    pub fn by(&self) -> &MergedBy {
        &self.record.by
    }

    /// Rows that will be written, without states that stay the same.
    pub fn changes(&self) -> impl Iterator<Item = &Change> {
        self.record.changes.iter().filter(|row| row.is_changed())
    }

    pub fn closes(&self) -> &[Closing] {
        &self.closes
    }

    /// Entrances of the joined record that stay behind, because nobody has proven them.
    pub fn left_behind(&self) -> &[Uuid] {
        &self.left
    }

    pub fn narrowed(&self) -> &[Narrowed] {
        &self.narrowed
    }

    /// See [`Merge::warnings`].
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Distinct organizations touched by this plan, sorted.
    pub fn organizations(&self) -> Vec<Uuid> {
        organizations_in(&self.record)
    }

    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }

    /// Asks the project. It is asked twice: for the screen, and again under the lock. Operator is not
    /// held by its rule: a broken rule would stop the repair as well.
    pub async fn judge<P: MergePolicy + ?Sized>(self, policy: &P) -> Judged {
        let ruling = match &self.record.by {
            MergedBy::Operator { .. } => Ok(MergeRuling::Allowed),
            MergedBy::Themself | MergedBy::Administrator { .. } | MergedBy::Unrecognized(_) => {
                policy.judge(&self.case).await.map_err(|error| error.0)
            }
        };
        Judged {
            draft: self,
            ruling,
        }
    }
}

impl Judged {
    pub fn draft(&self) -> &Draft {
        &self.draft
    }

    /// What stands in the way before anybody agreed. `Ok` means that the plan can be shown.
    pub fn verdict(&self) -> Result<(), Unsettled> {
        match &self.ruling {
            Ok(MergeRuling::Allowed) => Ok(()),
            Ok(MergeRuling::NeedsConfirmation(from)) => Err(Unsettled::NeedsConfirmation(*from)),
            Ok(MergeRuling::Refused { rule, reason }) => Err(Unsettled::RefusedByRule {
                rule: rule.clone(),
                reason: reason.clone(),
            }),
            Err(error) => Err(Unsettled::RuleFailed {
                error: error.clone(),
            }),
        }
    }

    /// The last step, under the lock: `self` comes from fresh rows, `shown` from the consent.
    pub fn settle(
        self,
        shown: &Fingerprint,
        consents: &[Consent],
        ticket: MergeTicket,
    ) -> Result<Merge, Unsettled> {
        if self.draft.fingerprint != *shown {
            return Err(Unsettled::Outdated(Box::new(self.draft)));
        }
        match self.verdict() {
            Err(Unsettled::NeedsConfirmation(from)) => {
                let agreed = |record: Uuid| {
                    consents
                        .iter()
                        .any(|consent| consent.record == record && consent.plan == *shown)
                };
                let (kept, gone) = (self.draft.kept(), self.draft.gone());
                let enough = match from {
                    ConfirmFrom::Kept => agreed(kept),
                    ConfirmFrom::Gone => agreed(gone),
                    ConfirmFrom::Both => agreed(kept) && agreed(gone),
                };
                if !enough {
                    return Err(Unsettled::NeedsConfirmation(from));
                }
            }
            other => other?,
        }
        let Draft {
            mut record,
            closes,
            warnings,
            ..
        } = self.draft;
        record.id = ticket.id;
        record.number = ticket.number;
        record.undo_until = record
            .merged_at
            .checked_add_signed(ticket.undo_for)
            .map_or(DateTime::<Utc>::MAX_UTC, |until| until.trunc_subsecs(6));
        Ok(Merge {
            event: PersonsMerged::of(&record),
            record,
            closes,
            warnings,
        })
    }
}

fn plan(request: &MergeRequest<'_>) -> Result<Draft, RefusalCause> {
    let MergeRequest {
        catalog,
        kept,
        gone,
        links,
        authority,
        ..
    } = *request;
    // The storage keeps microseconds; the undo compares what it reads with what was written here.
    let now = request.now.trunc_subsecs(6);
    if kept.id == gone.id {
        return Err(RefusalCause::SameRecord);
    }
    let before = Flat::new([kept, gone], now)?;
    for (rows, most) in [
        (before.len(), MAX_MERGE_ROWS),
        (before.most_in_organization(), MAX_ROWS_IN_ORGANIZATION),
    ] {
        if rows > most {
            return Err(RefusalCause::TooLarge { rows, most });
        }
    }
    // Rights first: whoever has none learns nothing about the records.
    for record in [kept, gone] {
        authority.has_proven(record.id, record.sign_in.strength())?;
        authority.covers(&before, record.id)?;
    }
    let states = [open_state(kept)?, open_state(gone)?];
    let themself = matches!(authority, Authority::Themself { .. });
    if themself && states.contains(&PersonState::Blocked) {
        return Err(RefusalCause::AdministratorNeeded);
    }
    let strengths = (kept.sign_in.strength(), gone.sign_in.strength());
    if strengths.0 < strengths.1 {
        return Err(RefusalCause::WeakerSignIn {
            kept: strengths.0,
            gone: strengths.1,
        });
    }

    let result = if states.contains(&PersonState::Blocked) {
        PersonState::Blocked
    } else {
        PersonState::Active
    };
    let [was_kept, was_gone] = states;
    let mut changes: Vec<Change> = [
        (kept, was_kept, result),
        (gone, was_gone, PersonState::Merged),
    ]
    .into_iter()
    .map(|(record, before, after)| {
        let status = Moved { before, after };
        Change::PersonStatus {
            person: record.id,
            changed_at: stamped(&status, record.status_changed_at, now),
            status,
        }
    })
    .collect();
    let mut closes = BTreeSet::from(Closing::everything_of(gone.id));
    if result == PersonState::Blocked {
        closes.extend(Closing::everything_of(kept.id));
    }
    let left = move_entrances(kept, gone, &authority, &mut changes)?;

    let mut shared = Vec::new();
    for pair in pair_memberships(&before, kept.id, gone.id, &mut changes) {
        let organization = pair.kept.1.organization;
        if themself
            && [pair.kept, pair.gone]
                .iter()
                .any(|(_, membership)| membership.state == MembershipState::Suspended)
        {
            return Err(RefusalCause::AdministratorNeeded);
        }
        if pair.kept.1.state != MembershipState::Suspended
            && pair.result() == MembershipState::Suspended
        {
            closes.insert(Closing::Delegations {
                person: kept.id,
                organization: Some(organization),
            });
        }
        shared.push(join_memberships(&before, &pair, now, &mut changes));
    }

    // Sessions opened under the easier conditions do not go on under the stricter ones.
    if changes
        .iter()
        .any(|change| matches!(change, Change::MembershipLimit { limit, .. } if limit.is_changed()))
    {
        closes.insert(Closing::Sessions { person: kept.id });
    }

    let mut after = before.clone();
    for change in &changes {
        after.apply(change);
    }
    let results = after.organizations_of(kept.id);
    for organization in &shared {
        if let Some(rows) = results.get(&organization.organization) {
            owner_without_denies(rows, now)?;
        }
    }
    authority.may_merge(&before, &after, kept.id, gone.id)?;
    let warnings = authority.left_without_owner(&before, &after, [kept.id, gone.id], now);
    let narrowed = narrowed(catalog, &before, &results, &shared, [kept.id, gone.id], now)?;

    let mut absorbed = joined_records(gone.id, links).absorbed;
    absorbed.push(gone.id);
    absorbed.sort_unstable();
    let closes: Vec<Closing> = closes.into_iter().collect();
    let mut lines = Lines::default();
    lines.add("by", &authority.merged_by());
    lines.add("absorbed", &absorbed);
    changes.iter().for_each(|row| lines.add_change(row));
    closes
        .iter()
        .for_each(|closing| lines.add("close", closing));
    left.iter().for_each(|entrance| lines.add("left", entrance));
    narrowed.iter().for_each(|row| lines.add("narrowed", row));
    lines.add_rows_of(&before, gone.id, now);

    Ok(Draft {
        case: MergeCase {
            kept: side(kept),
            gone: side(gone),
            by: authority.merged_by(),
        },
        record: MergeRecord {
            format: MERGE_RECORD_FORMAT,
            id: Uuid::nil(),
            number: 0,
            kept: kept.id,
            gone: gone.id,
            absorbed,
            by: authority.merged_by(),
            merged_at: now,
            undo_until: now,
            changes,
            shared,
        },
        closes,
        left,
        narrowed,
        warnings,
        fingerprint: lines.finish(),
    })
}

fn open_state(record: &PersonRecord) -> Result<PersonState, RefusalCause> {
    match PersonState::of(record.status) {
        Some(state @ (PersonState::Active | PersonState::Blocked)) => Ok(state),
        Some(PersonState::Merged) | None => Err(RefusalCause::RecordClosed {
            record: record.id,
            status: record.status,
        }),
    }
}

fn side(record: &PersonRecord) -> MergeSide {
    let entrances = record.entrances.iter();
    MergeSide {
        record: record.id,
        status: record.status,
        created_at: record.created_at,
        sign_in: record.sign_in.strength(),
        entrances: entrances.filter(|row| row.verified && !row.former).count(),
        memberships: record.memberships.len(),
    }
}
