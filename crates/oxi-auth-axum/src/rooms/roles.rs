//! Role definitions, assignments, and personal permissions (`RoleStore`).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditActor, AuditEntry};
use oxi_auth_core::dto::{
    AssignRoleRequest, CreateRoleRequest, CreatedIdResponse, EditRoleRequest, ErrorResponse,
    RoleItem, RolesListResponse, SetPersonalPermissionRequest,
};
use oxi_auth_core::ports::{
    Actor, AuditStore, NewAssignment, NewPersonal, RoleActor, RoleChange, RoleHolder, RoleStore,
};
use oxi_auth_core::principal::Principal;
use oxi_auth_core::rights::{Access, Confirmation, Question, auth};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, RequireTenant, confirmation_of};
use crate::state::AuthRouterState;

/// Permissions that allow seeing the list of roles of the organization.
const ROLE_VIEWERS: [&str; 4] = [
    auth::ROLES_EDIT,
    auth::ROLES_ASSIGN,
    auth::MEMBERS_VIEW,
    auth::MEMBERS_INVITE,
];

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/roles", get(list_roles))
        .route("/v1/auth/roles/create", post(create_role))
        .route(
            "/v1/auth/roles/{role_id}",
            patch(edit_role).delete(retire_role),
        )
        .route("/v1/auth/roles/assignments", post(assign_role))
        .route(
            "/v1/auth/roles/assignments/{assignment_id}",
            delete(revoke_assignment),
        )
        .route("/v1/auth/roles/personal", post(set_personal))
        .route(
            "/v1/auth/roles/personal/{personal_id}",
            delete(lift_personal),
        )
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct PlaceQuery {
    #[serde(default)]
    place_id: Option<Uuid>,
}

/// `GET /v1/auth/roles`: active roles of the caller's organization.
///
/// Requires any of `auth.roles.edit`, `auth.roles.assign`, `auth.members.view`, or
/// `auth.members.invite` at `place_id` (defaulting to the place of the session). Operator through
/// the operator door lists roles of `X-Tenant-Id` without writing to the client's audit log.
#[utoipa::path(
    get,
    path = "/v1/auth/roles",
    tag = "roles",
    security(("bearer_auth" = [])),
    params(PlaceQuery),
    responses(
        (status = 200, description = "Active roles of the organization", body = RolesListResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission to view roles", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_roles(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Query(query): Query<PlaceQuery>,
) -> Result<Json<RolesListResponse>, HttpAuthError> {
    match &caller.principal {
        Principal::Interactive(user) => {
            let place = query.place_id.unwrap_or(user.place_id);
            let now = state.clock.now();
            let held = state
                .roles
                .rights_of(tenant_id, user.person_id, vec![place], now)
                .await?;
            let catalog = state.roles.catalog();
            let perms = held.rights(&catalog).permissions_at(&held.places, place);
            let allowed = ROLE_VIEWERS
                .iter()
                .any(|needed| perms.iter().any(|held_code| held_code == needed));
            if !allowed {
                let access = held.check(
                    &catalog,
                    Question {
                        permission: auth::MEMBERS_VIEW,
                        place,
                        confirmation: Confirmation::Absent,
                    },
                );
                let Access::Denied(denial) = access else {
                    return Err(HttpAuthError::forbidden(
                        "permission_missing",
                        "the permission is missing",
                    ));
                };
                let entry = AuditEntry::right_refused(
                    tenant_id,
                    AuditActor::Person {
                        person: user.person_id,
                    },
                    auth::MEMBERS_VIEW,
                    place,
                    &denial,
                    held.at,
                )
                .in_session(Uuid::parse_str(&user.sid).ok());
                state.audit.record_refusal(entry);
                return Err(HttpAuthError::from(AuthError::Denied(denial)));
            }
        }
        Principal::Operator(_) => {
            let place = query.place_id.unwrap_or(tenant_id);
            require_access(&state, &caller, auth::MEMBERS_VIEW, place).await?;
        }
        Principal::Service(_) => {
            return Err(HttpAuthError::from(AuthError::InteractivePrincipalRequired));
        }
    }
    let roles = state
        .roles
        .roles_of(tenant_id)
        .await?
        .into_iter()
        .map(|role| RoleItem {
            id: role.id,
            name: role.name,
            is_owner: role.is_owner,
            permissions: role.permissions,
        })
        .collect();
    Ok(Json(RolesListResponse { roles }))
}

/// `POST /v1/auth/roles/create`.
#[utoipa::path(
    post,
    path = "/v1/auth/roles/create",
    tag = "roles",
    security(("bearer_auth" = [])),
    request_body = CreateRoleRequest,
    responses(
        (status = 201, description = "Role created", body = CreatedIdResponse),
        (status = 400, description = "Unknown permission or invalid role name", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.roles.edit permission or confirmation", body = ErrorResponse),
        (status = 409, description = "Role conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn create_role(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Json(req): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<CreatedIdResponse>), HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    let id = state
        .roles
        .create_role(tenant_id, actor, req.name, req.permissions)
        .await?;
    Ok((StatusCode::CREATED, Json(CreatedIdResponse { id })))
}

/// `PATCH /v1/auth/roles/{role_id}`.
#[utoipa::path(
    patch,
    path = "/v1/auth/roles/{role_id}",
    tag = "roles",
    security(("bearer_auth" = [])),
    params(("role_id" = Uuid, Path, description = "Role identifier")),
    request_body = EditRoleRequest,
    responses(
        (status = 204, description = "Role updated"),
        (status = 400, description = "Unknown permission or invalid edit", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.roles.edit permission or confirmation", body = ErrorResponse),
        (status = 404, description = "Role not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn edit_role(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(role_id): Path<Uuid>,
    Json(req): Json<EditRoleRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    let change = RoleChange {
        name: req.name,
        add: req.add,
        remove: req.remove,
    };
    state
        .roles
        .edit_role(tenant_id, actor, role_id, change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/auth/roles/{role_id}`.
#[utoipa::path(
    delete,
    path = "/v1/auth/roles/{role_id}",
    tag = "roles",
    security(("bearer_auth" = [])),
    params(("role_id" = Uuid, Path, description = "Role identifier")),
    responses(
        (status = 204, description = "Role retired"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.roles.edit permission or confirmation", body = ErrorResponse),
        (status = 404, description = "Role not found", body = ErrorResponse),
        (status = 409, description = "Role cannot be retired", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn retire_role(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(role_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    state.roles.retire_role(tenant_id, actor, role_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/roles/assignments`.
#[utoipa::path(
    post,
    path = "/v1/auth/roles/assignments",
    tag = "roles",
    security(("bearer_auth" = [])),
    request_body = AssignRoleRequest,
    responses(
        (status = 201, description = "Role assigned", body = CreatedIdResponse),
        (status = 400, description = "Invalid holder or place", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.roles.assign permission or exceeds caller rights", body = ErrorResponse),
        (status = 404, description = "Role, holder, or place not found", body = ErrorResponse),
        (status = 409, description = "Assignment conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn assign_role(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Json(req): Json<AssignRoleRequest>,
) -> Result<(StatusCode, Json<CreatedIdResponse>), HttpAuthError> {
    let holder = match (req.membership_id, req.service_client_id) {
        (Some(id), None) => RoleHolder::Member(id),
        (None, Some(client_id)) if !client_id.trim().is_empty() => RoleHolder::Service(client_id),
        _ => {
            return Err(HttpAuthError::bad_request(
                "invalid_request",
                "provide either membership_id or service_client_id",
            ));
        }
    };
    let actor = actor_of(&state, &caller).await?;
    let assignment = NewAssignment {
        holder,
        role_id: req.role_id,
        place_id: req.place_id,
        expires_at: req.expires_at,
    };
    let id = state
        .roles
        .assign_role(tenant_id, actor, assignment)
        .await?;
    Ok((StatusCode::CREATED, Json(CreatedIdResponse { id })))
}

/// `DELETE /v1/auth/roles/assignments/{assignment_id}`.
#[utoipa::path(
    delete,
    path = "/v1/auth/roles/assignments/{assignment_id}",
    tag = "roles",
    security(("bearer_auth" = [])),
    params(("assignment_id" = Uuid, Path, description = "Role assignment identifier")),
    responses(
        (status = 204, description = "Role assignment revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.roles.assign permission or cannot change own role", body = ErrorResponse),
        (status = 404, description = "Assignment not found", body = ErrorResponse),
        (status = 409, description = "Cannot remove last owner", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_assignment(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(assignment_id): Path<Uuid>,
) -> Result<Response, HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    let warning = state
        .roles
        .revoke_assignment(tenant_id, actor, assignment_id)
        .await?;
    Ok(match warning {
        Some(warning) => (StatusCode::OK, Json(warning)).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

/// `POST /v1/auth/roles/personal`.
#[utoipa::path(
    post,
    path = "/v1/auth/roles/personal",
    tag = "roles",
    security(("bearer_auth" = [])),
    request_body = SetPersonalPermissionRequest,
    responses(
        (status = 201, description = "Personal permission recorded", body = CreatedIdResponse),
        (status = 400, description = "Unknown permission or invalid place", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission or exceeds caller rights", body = ErrorResponse),
        (status = 404, description = "Member or place not found", body = ErrorResponse),
        (status = 409, description = "Cannot deny permission on owner", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn set_personal(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Json(req): Json<SetPersonalPermissionRequest>,
) -> Result<(StatusCode, Json<CreatedIdResponse>), HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    let personal = NewPersonal {
        membership_id: req.membership_id,
        permission: req.permission,
        effect: req.effect.into(),
        place_id: req.place_id,
        expires_at: req.expires_at,
        reason: req.reason,
    };
    let id = state.roles.set_personal(tenant_id, actor, personal).await?;
    Ok((StatusCode::CREATED, Json(CreatedIdResponse { id })))
}

/// `DELETE /v1/auth/roles/personal/{personal_id}`.
#[utoipa::path(
    delete,
    path = "/v1/auth/roles/personal/{personal_id}",
    tag = "roles",
    security(("bearer_auth" = [])),
    params(("personal_id" = Uuid, Path, description = "Personal permission row identifier")),
    responses(
        (status = 204, description = "Personal permission lifted"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission or cannot change own rights", body = ErrorResponse),
        (status = 404, description = "Personal permission not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn lift_personal(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(personal_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let actor = actor_of(&state, &caller).await?;
    state
        .roles
        .lift_personal(tenant_id, actor, personal_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn actor_of(
    state: &AuthRouterState,
    caller: &AuthPrincipal,
) -> Result<RoleActor, HttpAuthError> {
    caller.ensure_live(state).await?;
    match &caller.principal {
        Principal::Interactive(user) => Ok(RoleActor::Person(Actor {
            person_id: user.person_id,
            confirmation: confirmation_of(state, user).await?,
            session: Uuid::parse_str(&user.sid).ok(),
        })),
        Principal::Operator(oxi) => Ok(RoleActor::Operator { key: oxi.key_id }),
        Principal::Service(_) => Err(HttpAuthError::from(AuthError::InteractivePrincipalRequired)),
    }
}
