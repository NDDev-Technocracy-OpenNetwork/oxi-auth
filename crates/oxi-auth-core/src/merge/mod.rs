//! Joining two records of one person and undoing it: the decision without the storage.
//!
//! No storage, no network, no clock: rows and the moment come as arguments, changes go out.
//!
//! # What an undo never does
//!
//! 1. **It is not a way around a restriction.** A block of the person, a suspended or ended
//!    membership and a personal deny that were made after the merge were meant for the whole person.
//!    In a shared organization they stay on both records. Otherwise somebody who was shut out
//!    would walk in through the second record. A block or a suspension set again after the merge
//!    counts as a later one, although it looks the same: `status_changed_at` tells. Denies made before the merge stay on both too when
//!    something was given after it (a role, a longer term, a membership opened again, another deny
//!    lifted): it was given to somebody who had these denies. An edited list of permissions of a
//!    role does not count: it was given to everybody who has the role.
//! 2. It does not take back what a person did later. A row goes back only while it holds exactly
//!    what the merge has put there. A former address made primary stays with the one who did it.
//! 3. It does not bring back sessions, sent codes and work handed to agents.
//!
//! # What goes over
//!
//! | | with the merge | with the undo |
//! |---|---|---|
//! | verified email, phone, external account | to the kept record, as a former one | back, as it was |
//! | unverified address | stays behind: it may be a stranger's | |
//! | membership only the joined record had | goes over whole | goes back with every later change |
//! | roles and additions in a shared organization | go over one by one, equal ones too | back |
//! | personal denies in a shared organization | go over | back |
//! | what a shared organization demands, such as a second step | the stricter of two stays | back, unless somebody has changed it |
//! | roles given after the merge | | stay, and are closed if the kept membership had ended |
//! | password, second step, passkeys, PIN | stay with their record and do not work | work again |
//! | sessions, codes, work of agents | closed for good | closed at both |
//!
//! A former entrance does not sign in: by default a hint goes to it, see [`FormerEntrances`]. A
//! person who merges their own records may leave entrances of the joined one open, but only those
//! they have proven right now. The same rule holds for an email, a phone and an external account.
//!
//! # Why the sign-in does not get weaker
//!
//! The record that stays must be at least as hard to enter as the other one ([`SignIn`]).
//! Otherwise roles from behind a second step would end up behind one password. The way out is
//! to swap the records or to turn on the second step first.
//!
//! # States of a shared membership
//!
//! | kept \ joined | active | suspended | ended |
//! |---|---|---|---|
//! | active | active | suspended | active |
//! | suspended | suspended | suspended | suspended |
//! | ended | active | suspended | ended |
//!
//! A person is blocked when either record was blocked.
//!
//! # Size
//!
//! Both records together may have [`MAX_MERGE_ROWS`] rows, and [`MAX_ROWS_IN_ORGANIZATION`] roles
//! and personal rows in one organization. A bigger merge is refused as a whole and never done in
//! parts: rows that are not needed are closed first. The undo has no limit: a person must not lose
//! it by growing.
//!
//! # What the caller must do
//!
//! 1. Take the locks in the order of the whole module: organizations, then people, each by number.
//!    Read the memberships of both without a lock, enter the queue of every organization as the one
//!    who changes rights, lock both people, and read again. If an organization has appeared, start
//!    over. The other order meets the block of a person half-way and both wait forever.
//! 2. Read the rows and the clock after the locks, and write everything in the same transaction.
//!    Give the rows as they are: ended memberships, closed roles, the whole history of links. An
//!    ended membership has no working rows: whoever ends it closes them, otherwise the merge is
//!    refused. Entrances that belong to somebody else by now are not in the rows.
//! 3. Write `status_changed_at` with every change of a status, also when the status is set to the
//!    same one again. A merge and an undo bring its value in [`Change`].
//! 4. Never change the value of an address in place: another address is another row.
//! 5. For an administrator, check with [`Rights::check`](crate::rights::Rights::check) in every
//!    organization that they may manage people at all. Here is checked only how much.
//! 6. Ask the project again under the lock, and keep [`Judged::settle`] and [`Undo::settle`] the
//!    only way to the changes.
//! 7. Send a confirmation to a stored entrance of the record that is named, and bind it to the
//!    fingerprint of the plan.
//! 8. Not use former entrances for codes and for restoring access, unless
//!    [`FormerEntrances::lets_in`] says so. On the screen a former address looks like an unknown
//!    one; the hint goes by mail and does not show the main address in full.
//! 9. Verify an address that stands both unverified at the kept record and as a former one by
//!    clearing the former mark, not by a second verified row.
//! 10. Write to the erasure journal every number from [`joined_records`].
//!
//! # Who may see that a record was merged
//!
//! The person, and whoever manages them in every organization they belong to. An organization
//! sees only its own membership. Refusals follow the same rule: the caller gets
//! [`Refusal::for_caller`], which names no organization.

mod authority;
mod change;
mod draft;
mod event;
mod fingerprint;
mod flat;
mod join;
mod narrowed;
mod policy;
mod record;
mod refusal;
mod undo;

pub use authority::{AdministratorIn, Authority, FreshProof, OwnersIn};
pub use change::{
    Binding, Change, Closing, KnownRow, Limit, MERGE_RECORD_FORMAT, MembershipState, MergeRecord,
    MergedBy, Moved, PersonState, SharedOrganization,
};
pub use draft::{
    DEFAULT_UNDO_DAYS, Draft, Judged, MAX_MERGE_ROWS, MAX_ROWS_IN_ORGANIZATION, Merge,
    MergeRequest, MergeTicket, Unsettled,
};
pub use event::{PersonsMerged, PersonsSeparated};
pub use fingerprint::Fingerprint;
pub use narrowed::Narrowed;
pub use policy::{
    AllowMerges, ConfirmFrom, Consent, DynMergePolicy, MergeCase, MergePolicy, MergePolicyError,
    MergeRuling, MergeSide,
};
pub use record::{
    EntranceKind, EntranceRow, FormerEntrances, Joined, KeepReason, Limits, MembershipRow,
    MergeLink, PersonRecord, SignIn, Strength, joined_records, suggest_kept,
};
pub use refusal::{MergeError, Refusal, RefusalAnswer, RefusalCause};
pub use undo::{DenyCopy, ReplayUndoRequest, Separation, StayReason, Stayed, Undo, UndoRequest};
