//! Who asks for a merge, with their rights in every organization of both records.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use oxi_auth_core::merge::{
    AdministratorIn, Authority, OwnersIn, PersonRecord, Refusal, RefusalCause,
};
use oxi_auth_core::ports::{Actor, MergeAsker};
use oxi_auth_core::rights::{
    Access, Confirmation, DenialAnswer, HeldRights, MemberRows, PermissionCatalog, Question, auth,
};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::db::{AuthTx, Identity, map_pg_err};
use crate::store::roles::{owners_of, rights_of};

/// Keeps the rows alive for as long as the rights are used.
pub(super) struct Desk<'a> {
    asker: &'a MergeAsker,
    organizations: Vec<Office>,
}

struct Office {
    organization: Uuid,
    /// `None` for Operator: it has no rights here and needs none.
    held: Option<HeldRights>,
    owners: Vec<MemberRows>,
}

impl<'a> Desk<'a> {
    /// The queues of all these organizations are held, so the rights stay what they are.
    pub(super) async fn open(
        tx: &mut AuthTx<'_, Identity>,
        asker: &'a MergeAsker,
        records: [&PersonRecord; 2],
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let mut desk = Self {
            asker,
            organizations: Vec::new(),
        };
        let actor = match asker {
            MergeAsker::Themself { .. } => return Ok(desk),
            MergeAsker::Administrator {
                actor,
                second_factor,
            } => Some((*actor, *second_factor)),
            MergeAsker::Operator { .. } => None,
        };
        let organizations: BTreeSet<Uuid> = records
            .iter()
            .flat_map(|record| record.memberships.iter().map(|row| row.rows.root))
            .collect();
        for organization in organizations {
            let held = match actor {
                Some((actor, second_factor)) => {
                    Some(let_in(tx, organization, actor, second_factor, now).await?)
                }
                None => None,
            };
            let owners = owners_of(tx, organization, now).await?;
            desk.organizations.push(Office {
                organization,
                held,
                owners,
            });
        }
        Ok(desk)
    }

    pub(super) fn organizations<'d>(
        &'d self,
        catalog: &'d PermissionCatalog,
    ) -> Vec<AdministratorIn<'d>> {
        let offices = self.organizations.iter();
        offices
            .filter_map(|office| {
                Some(AdministratorIn {
                    organization: office.organization,
                    rights: office.held.as_ref()?.rights(catalog),
                    owners: &office.owners,
                })
            })
            .collect()
    }

    pub(super) fn owners(&self) -> Vec<OwnersIn<'_>> {
        let offices = self.organizations.iter();
        offices
            .map(|office| OwnersIn {
                organization: office.organization,
                owners: &office.owners,
            })
            .collect()
    }

    pub(super) fn authority<'d>(
        &'d self,
        organizations: &'d [AdministratorIn<'d>],
        owners: &'d [OwnersIn<'d>],
    ) -> Authority<'d> {
        match self.asker {
            MergeAsker::Themself {
                proofs,
                keep_entrances,
            } => Authority::Themself {
                proofs,
                keep_entrances,
            },
            MergeAsker::Operator { key } => Authority::Operator { key: *key, owners },
            MergeAsker::Administrator { actor, .. } => Authority::Administrator {
                person: actor.person_id,
                organizations,
            },
        }
    }
}

/// The administrator may manage people in this organization.
async fn let_in(
    tx: &mut AuthTx<'_, Identity>,
    organization: Uuid,
    actor: Actor,
    second_factor: bool,
    now: DateTime<Utc>,
) -> AuthResult<HeldRights> {
    let held = rights_of(tx, organization, actor.person_id, &[organization], now).await?;
    let requires_second_factor: bool = sqlx::query_scalar(
        "SELECT requires_second_factor FROM membership
         WHERE tenant_id = $1 AND person_id = $2",
    )
    .bind(organization)
    .bind(actor.person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .unwrap_or(false);
    let confirmation = if requires_second_factor && !second_factor {
        Confirmation::Absent
    } else {
        actor.confirmation
    };
    let question = Question {
        permission: auth::MEMBERS_MANAGE,
        place: organization,
        confirmation,
    };
    match held.check(&tx.catalog(), question) {
        Access::Allowed(_) => Ok(held),
        // Says nothing about the organization: every one of them asks for it.
        Access::Denied(denial) if denial.for_caller() == DenialAnswer::ConfirmationRequired => {
            Err(AuthError::Denied(denial))
        }
        Access::Denied(_) => Err(Refusal::from(RefusalCause::NoRightsIn { organization }).into()),
    }
}
