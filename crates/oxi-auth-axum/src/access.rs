//! Whether the caller may do this here.
//!
//! Signing in says who somebody is. What they may do is asked separately, about one permission at
//! one place, and is read from the database every time: a role taken away is gone with the next
//! request.

use oxi_auth_core::audit::{AuditActor, AuditEntry};
use oxi_auth_core::delegation::Actor;
use oxi_auth_core::ports::{AuditStore, PlaceStore, RoleStore};
use oxi_auth_core::principal::{InteractiveUser, Principal, ServicePrincipal};
use oxi_auth_core::rights::{
    Access, Confirmation, Denial, DenialAnswer, HeldRights, PlacePath, PlaceRow, PlaceStatus,
    PlaceTree, Question, check_operator,
};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, confirmation_of};
use crate::state::AuthRouterState;

/// Let the caller through or refuse, and write the refusal down.
///
/// A person and a service have roles alike. A permission that needs a fresh confirmation asks the
/// same of a person as [`RequireFreshAuth`](crate::RequireFreshAuth). For services (both service
/// JWTs and service access keys) and Operator keys, credential liveness is re-checked in PostgreSQL
/// so credentials revoked after extractor verification (for example during a slow request body)
/// cannot pass. Operator through the operator door is checked with [`check_operator`]: closed places and
/// confirmations do not stop it, an unknown or foreign place answers 404, and nothing goes to the
/// client's audit log.
///
/// Whoever then changes data on the strength of the answer asks inside the transaction instead,
/// with `oxi_auth_pg::store::require` (or `require_operator` for Operator): otherwise the role may be
/// taken away in between.
///
/// ```no_run
/// # use oxi_auth_axum::{AuthPrincipal, AuthRouterState, HttpAuthError, require_access};
/// # async fn handler(state: &AuthRouterState, caller: AuthPrincipal, branch: uuid::Uuid)
/// # -> Result<(), HttpAuthError> {
/// require_access(state, &caller, "cases.edit", branch).await?;
/// # Ok(())
/// # }
/// ```
pub async fn require_access(
    state: &AuthRouterState,
    caller: &AuthPrincipal,
    permission: &str,
    place: Uuid,
) -> Result<(), HttpAuthError> {
    require_access_actor(state, caller, permission, place)
        .await
        .map(|_| ())
}

/// Same as [`require_access`], also returning the caller's resolved [`Actor`] so rooms can
/// attribute follow-up refusals to the actual caller without issuing an extra database query.
pub(crate) async fn require_access_actor(
    state: &AuthRouterState,
    caller: &AuthPrincipal,
    permission: &str,
    place: Uuid,
) -> Result<Actor, HttpAuthError> {
    let tenant_caller = match &caller.principal {
        Principal::Interactive(user) => {
            if user.locked {
                return Err(HttpAuthError::from(AuthError::SessionLocked));
            }
            TenantCaller::Interactive(user)
        }
        Principal::Service(service) => {
            caller.ensure_live(state).await?;
            TenantCaller::Service(service)
        }
        Principal::Operator(oxi) => {
            caller.ensure_live(state).await?;
            let path = state.places.path_of(oxi.tenant_id, place).await?;
            let tree = place_tree_from_path(path)?;
            check_operator(&tree, place, oxi.key_id).granted()?;
            return Ok(Actor::Operator { key: oxi.key_id });
        }
    };
    let (access, held) = ask(state, tenant_caller, permission, place).await?;
    let Access::Denied(denial) = access else {
        let actor = match tenant_caller {
            TenantCaller::Interactive(user) => Actor::Person {
                person: user.person_id,
            },
            TenantCaller::Service(_) => Actor::Service {
                service: held.rows.person_id,
            },
        };
        return Ok(actor);
    };
    write_down(state, tenant_caller, &held, permission, place, &denial);
    Err(HttpAuthError::from(AuthError::Denied(denial)))
}

/// Whether the person may do more here than everybody may. It is no refusal when they may not, so
/// nothing is written down; a missing confirmation is still asked for.
pub(crate) async fn may(
    state: &AuthRouterState,
    user: &InteractiveUser,
    permission: &str,
    place: Uuid,
) -> Result<bool, HttpAuthError> {
    match ask(state, TenantCaller::Interactive(user), permission, place)
        .await?
        .0
    {
        Access::Allowed(_) => Ok(true),
        Access::Denied(denial) if denial.for_caller() == DenialAnswer::ConfirmationRequired => {
            Err(HttpAuthError::from(AuthError::Denied(denial)))
        }
        Access::Denied(_) => Ok(false),
    }
}

async fn ask(
    state: &AuthRouterState,
    caller: TenantCaller<'_>,
    permission: &str,
    place: Uuid,
) -> Result<(Access, HeldRights), HttpAuthError> {
    let held = held_by(state, caller, place)
        .await
        .map_err(HttpAuthError::from)?;
    let catalog = state.roles.catalog();
    let check = |confirmation| {
        let question = Question {
            permission,
            place,
            confirmation,
        };
        held.check(&catalog, question)
    };
    let mut access = check(Confirmation::Absent);
    if let (Access::Denied(denial), TenantCaller::Interactive(user)) = (&access, caller)
        && denial.for_caller() == DenialAnswer::ConfirmationRequired
    {
        access = check(confirmation_of(state, user).await?);
    }
    Ok((access, held))
}

#[derive(Clone, Copy)]
enum TenantCaller<'a> {
    Interactive(&'a InteractiveUser),
    Service(&'a ServicePrincipal),
}

impl TenantCaller<'_> {
    const fn tenant_id(self) -> Uuid {
        match self {
            Self::Interactive(user) => user.tenant_id,
            Self::Service(service) => service.tenant_id,
        }
    }
}

async fn held_by(
    state: &AuthRouterState,
    caller: TenantCaller<'_>,
    place: Uuid,
) -> AuthResult<HeldRights> {
    let (tenant_id, now, places) = (caller.tenant_id(), state.clock.now(), vec![place]);
    match caller {
        TenantCaller::Interactive(user) => {
            let person_id = user.person_id;
            state
                .roles
                .rights_of(tenant_id, person_id, places, now)
                .await
        }
        TenantCaller::Service(service) => {
            let client_id = &service.client_id;
            state
                .roles
                .rights_of_service(tenant_id, client_id, places, now)
                .await
        }
    }
}

/// The refusal goes to the audit log through a line of its own, so nobody waits for it.
fn write_down(
    state: &AuthRouterState,
    caller: TenantCaller<'_>,
    held: &HeldRights,
    permission: &str,
    place: Uuid,
    denial: &Denial,
) {
    let (actor, session) = match caller {
        TenantCaller::Interactive(user) => (
            AuditActor::Person {
                person: user.person_id,
            },
            Uuid::parse_str(&user.sid).ok(),
        ),
        TenantCaller::Service(_) => (
            AuditActor::Service {
                service: held.rows.person_id,
            },
            None,
        ),
    };
    let organization = caller.tenant_id();
    let entry = AuditEntry::right_refused(organization, actor, permission, place, denial, held.at);
    state.audit.record_refusal(entry.in_session(session));
}

fn place_tree_from_path(ids: Option<Vec<Uuid>>) -> AuthResult<PlaceTree> {
    let Some(ids) = ids else {
        return Ok(PlaceTree::default());
    };
    let mut rows = Vec::with_capacity(ids.len());
    for len in 1..=ids.len() {
        let path = PlacePath::try_from(ids[..len].to_vec())
            .map_err(|err| AuthError::Serialization(err.to_string()))?;
        rows.push(PlaceRow {
            path,
            status: PlaceStatus::Active,
        });
    }
    PlaceTree::new(rows).map_err(|err| AuthError::Serialization(err.to_string()))
}
