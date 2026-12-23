//! Runs a merge and an undo on the small storage, the way a real one would.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::merge::{
    AdministratorIn, Authority, Draft, FreshProof, Merge, MergeCase, MergePolicy, MergePolicyError,
    MergeRequest, MergeRuling, MergeTicket, OwnersIn, Refusal, RefusalCause, Separation, Undo,
    UndoRequest,
};
use oxi_auth_core::rights::{MemberRows, PermissionCatalog, Rights};

use super::world::{Id, ORGS, OWNER, Stored, World, catalog, uuid};

/// Who asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// Has signed in to both, with every address, and keeps these ones open.
    Themself {
        keep: Vec<Id>,
    },
    Admin(Id),
    /// With this key.
    Operator(Id),
}

/// Rows of an administrator and of all owners, kept alive for as long as the rights are used.
pub struct Desk {
    catalog: PermissionCatalog,
    own: Vec<(Id, MemberRows, Vec<MemberRows>)>,
    now: DateTime<Utc>,
}

impl Desk {
    pub fn new(world: &World, admin: Id, orgs: &[Id]) -> Self {
        let own = orgs.iter().map(|org| {
            let owners = world.rows.members.iter().filter(|(id, member)| {
                let mut roles = world.rows.roles.values();
                member.org == *org && roles.any(|row| row.member == **id && row.role == OWNER)
            });
            let owners = owners.map(|(_, member)| world.member_rows(member.person, *org));
            (*org, world.member_rows(admin, *org), owners.collect())
        });
        Self {
            catalog: catalog(),
            own: own.collect(),
            now: world.now,
        }
    }

    pub fn owners(&self) -> Vec<OwnersIn<'_>> {
        let own = self.own.iter();
        own.map(|(org, _, owners)| OwnersIn {
            organization: uuid(*org),
            owners,
        })
        .collect()
    }

    pub fn rights(&self) -> Vec<AdministratorIn<'_>> {
        let own = self.own.iter();
        own.map(|(org, rows, owners)| AdministratorIn {
            organization: uuid(*org),
            rights: Rights::of_member(&self.catalog, rows, self.now),
            owners,
        })
        .collect()
    }
}

pub fn themself() -> By {
    By::Themself { keep: vec![] }
}

/// The futures here never wait for anything.
pub fn wait<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the future waits"),
    }
}

/// The rule of a project that always answers the same.
pub struct Always(pub Result<MergeRuling, String>);

impl MergePolicy for Always {
    async fn judge(&self, _: &MergeCase) -> Result<MergeRuling, MergePolicyError> {
        self.0.clone().map_err(MergePolicyError)
    }
}

pub fn proofs(world: &World, people: &[Id]) -> Vec<FreshProof> {
    let proof = |person: &Id| FreshProof {
        record: uuid(*person),
        strength: world.rows.people[person].sign_in.strength(),
        entrances: world
            .rows
            .entrances
            .iter()
            .filter(|(_, row)| row.owner == *person)
            .map(|(id, _)| uuid(*id))
            .collect(),
    };
    people.iter().map(proof).collect()
}

pub fn draft(world: &World, kept: Id, gone: Id, by: &By) -> Result<Draft, Refusal> {
    let (keep, desk) = match by {
        By::Themself { keep } => (keep.clone(), Desk::new(world, kept, &[])),
        By::Admin(admin) => (vec![], Desk::new(world, *admin, &ORGS)),
        By::Operator(_) => (vec![], Desk::new(world, kept, &ORGS)),
    };
    let keep: Vec<_> = keep.into_iter().map(uuid).collect();
    let (proofs, rights) = (proofs(world, &[kept, gone]), desk.rights());
    let owners = desk.owners();
    let authority = match by {
        By::Themself { .. } => Authority::Themself {
            proofs: &proofs,
            keep_entrances: &keep,
        },
        By::Admin(admin) => Authority::Administrator {
            person: uuid(*admin),
            organizations: &rights,
        },
        By::Operator(key) => Authority::Operator {
            key: uuid(*key),
            owners: &owners,
        },
    };
    draft_as(world, kept, gone, authority)
}

pub fn draft_as(
    world: &World,
    kept: Id,
    gone: Id,
    authority: Authority<'_>,
) -> Result<Draft, Refusal> {
    Draft::new(&MergeRequest {
        catalog: &catalog(),
        kept: &world.record(kept),
        gone: &world.record(gone),
        links: &world.links(),
        authority,
        now: world.now,
    })
}

pub fn ticket(world: &mut World) -> MergeTicket {
    MergeTicket {
        id: uuid(world.id()),
        number: world.merges.len() as u64 + 1,
        undo_for: Duration::days(30),
    }
}

/// Merges at once, with a project that allows it. The record goes through JSON, as in a database.
pub fn merge(world: &mut World, kept: Id, gone: Id, by: &By) -> Result<Merge, Refusal> {
    let draft = draft(world, kept, gone, by)?;
    let shown = draft.fingerprint().clone();
    let ticket = ticket(world);
    let judged = wait(draft.judge(&Always(Ok(MergeRuling::Allowed))));
    let merge = judged.settle(&shown, &[], ticket).expect("settled");
    world.write(&merge.record.changes);
    world.ended_have_nothing();
    let text = serde_json::to_string(&merge.record).expect("a record becomes text");
    let record = serde_json::from_str(&text).expect("text becomes a record");
    assert_eq!(merge.record, record);
    world.merges.push(Stored {
        record,
        undone: false,
    });
    Ok(merge)
}

pub fn undo_plan(world: &World, number: usize, by: &By) -> Result<Undo, Refusal> {
    let record = &world.merges[number].record;
    let (kept, gone) = (record.kept.as_u128(), record.gone.as_u128());
    let proofs = proofs(world, &[kept]);
    let desk = match by {
        By::Themself { .. } => Desk::new(world, kept, &[]),
        By::Operator(_) => Desk::new(world, kept, &ORGS),
        By::Admin(admin) => Desk::new(world, *admin, &ORGS),
    };
    let (rights, owners) = (desk.rights(), desk.owners());
    Undo::new(&UndoRequest {
        record,
        kept: &world.record(kept),
        gone: &world.record(gone),
        links: &world.links(),
        authority: match by {
            By::Themself { .. } => Authority::Themself {
                proofs: &proofs,
                keep_entrances: &[],
            },
            By::Admin(admin) => Authority::Administrator {
                person: uuid(*admin),
                organizations: &rights,
            },
            By::Operator(key) => Authority::Operator {
                key: uuid(*key),
                owners: &owners,
            },
        },
        now: world.now,
    })
}

pub fn undo(world: &mut World, number: usize, by: &By) -> Result<Separation, Refusal> {
    let plan = undo_plan(world, number, by)?;
    let shown = plan.fingerprint().clone();
    let separation = plan.settle(&shown).expect("settled");
    world.write(&separation.changes);
    world.copy(&separation.copies);
    world.revoke(&separation.revokes, separation.event.separated_at);
    world.ended_have_nothing();
    world.merges[number].undone = true;
    Ok(separation)
}

pub fn why<T: std::fmt::Debug>(result: Result<T, Refusal>) -> RefusalCause {
    result.expect_err("a refusal").for_journal().clone()
}
