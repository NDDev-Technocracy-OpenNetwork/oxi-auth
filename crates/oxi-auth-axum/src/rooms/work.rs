//! Agents, work handed to them, and receipts for its results.
//!
//! The handlers only say who asks. What they may, the storage finds out itself in the transaction
//! of the command, and it writes the audit log there too.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::Caller;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::delegation::{
    AcceptedState, AgentStatus, Asker, DelegationOrder, KeyError, RejectionAnswer, StateKey,
    SubjectName,
};
use oxi_auth_core::dto::{
    AcceptResultRequest, AddAgentRequest, AgentView, AsAgent, ChangedResponse, CheckWorkRequest,
    DelegateRequest, DelegationView, ErrorResponse, ReceiptView, ReceiptsQuery, ReceiptsResponse,
    RevokeDelegationRequest, WorkRefusedResponse, WorkState,
};
use oxi_auth_core::ports::{AgentStore, DelegationStore, NewAgent};
use oxi_auth_core::principal::Principal;
use oxi_auth_core::rights::{MAX_PERMISSIONS, auth};
use serde::Deserialize;
use uuid::Uuid;

use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::events::ErrorCode;
use crate::extractors::{AuthPrincipal, KeyCaller, RequireTenant, TENANT_HEADER, confirmation_of};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::state::AuthRouterState;

const USUAL_PAGE: u16 = 100;
const LONGEST_PAGE: u16 = 500;
const MAX_PERMISSION_CODE_BYTES: usize = 100;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/agents", get(list_agents))
        .route("/v1/auth/agents/{agent_id}", post(add_agent))
        .route("/v1/auth/agents/{agent_id}/disable", post(disable_agent))
        .route("/v1/auth/agents/{agent_id}/enable", post(enable_agent))
        .route("/v1/auth/work/delegations", post(delegate))
        .route(
            "/v1/auth/work/delegations/{delegation_id}/revoke",
            post(revoke_delegation),
        )
        .route("/v1/auth/work/results", post(accept_result))
        .route("/v1/auth/work/check", post(check_work))
        .route("/v1/auth/work/receipts", get(receipts))
}

/// A refusal of a command about work tells more than a code: where to start again, for example.
pub(crate) enum WorkError {
    Refused {
        status: StatusCode,
        code: &'static str,
        body: WorkRefusedResponse,
    },
    Other(HttpAuthError),
}

impl From<HttpAuthError> for WorkError {
    fn from(err: HttpAuthError) -> Self {
        Self::Other(err)
    }
}

impl From<AuthError> for WorkError {
    fn from(err: AuthError) -> Self {
        let AuthError::WorkRefused(rejection) = &err else {
            return Self::Other(HttpAuthError::from(err));
        };
        let (last, permissions) = match rejection.for_caller() {
            RejectionAnswer::StaleParent { last } | RejectionAnswer::ChainDiffers { last } => {
                (last.map(WorkState::from), vec![])
            }
            RejectionAnswer::UnknownPermissions { permissions }
            | RejectionAnswer::ConfirmationRequired { permissions } => (None, permissions),
            _ => (None, vec![]),
        };
        let usual = HttpAuthError::from(err);
        Self::Refused {
            status: usual.status,
            code: usual.code,
            body: WorkRefusedResponse {
                error: usual.code.to_owned(),
                message: usual.message,
                last,
                permissions,
            },
        }
    }
}

impl From<KeyError> for WorkError {
    fn from(_: KeyError) -> Self {
        Self::Other(HttpAuthError::bad_request("invalid_key", "invalid key"))
    }
}

impl IntoResponse for WorkError {
    fn into_response(self) -> Response {
        match self {
            Self::Refused { status, code, body } => {
                let mut resp = (status, Json(body)).into_response();
                resp.extensions_mut().insert(ErrorCode(code));
                resp
            }
            Self::Other(err) => err.into_response(),
        }
    }
}

/// Caller of a work route: a person, a service (token or key), Operator through the operator door, or
/// an agent carrying its own key.
pub(crate) enum WorkCaller {
    Principal(Box<RequireTenant>),
    Agent {
        organization: Uuid,
        agent: Uuid,
        key: Uuid,
    },
}

impl<S> FromRequestParts<S> for WorkCaller
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        match Option::<KeyCaller>::from_request_parts(parts, state).await? {
            Some(KeyCaller(Caller::Agent {
                organization,
                agent,
                key,
            })) => {
                if let Some(raw_hdr) = parts.headers.get(TENANT_HEADER) {
                    let hdr_str = raw_hdr.to_str().map_err(|_| {
                        HttpAuthError::bad_request(
                            "invalid_tenant_header",
                            "invalid X-Tenant-Id header",
                        )
                    })?;
                    let requested = Uuid::parse_str(hdr_str.trim()).map_err(|_| {
                        HttpAuthError::bad_request(
                            "invalid_tenant_header",
                            "X-Tenant-Id must be a UUID",
                        )
                    })?;
                    if requested != organization {
                        let ev = AuthAuditEvent::new(
                            organization,
                            AuthAuditAction::AccessDenied,
                            AuditOutcome::SecurityAlert,
                            auth_state.clock.now(),
                        )
                        .with_error_code("tenant_isolation_violation");
                        record_audit_and_telemetry(&auth_state, ev, "/<unmatched>", "4xx").await;
                        return Err(HttpAuthError::from(AuthError::TenantIsolationViolation));
                    }
                }
                Ok(Self::Agent {
                    organization,
                    agent,
                    key,
                })
            }
            Some(KeyCaller(caller @ (Caller::Service { .. } | Caller::Operator { .. }))) => {
                let principal =
                    AuthPrincipal::from_verified_key(&auth_state, parts, caller).await?;
                let tenant = RequireTenant::from_principal(&auth_state, parts, principal).await?;
                Ok(Self::Principal(Box::new(tenant)))
            }
            None => {
                let tenant = RequireTenant::from_request_parts(parts, state).await?;
                Ok(Self::Principal(Box::new(tenant)))
            }
        }
    }
}

/// Who asks, for the storage. Re-checks Operator key, service access key, and service JWT liveness
/// after reading a request body so slow bodies cannot act past revocation.
async fn asker(state: &AuthRouterState, caller: &AuthPrincipal) -> Result<Asker, HttpAuthError> {
    caller.ensure_live(state).await?;
    match &caller.principal {
        Principal::Interactive(user) => Ok(Asker::Person {
            person: user.person_id,
            confirmation: confirmation_of(state, user).await?,
            session: Uuid::parse_str(&user.sid).ok(),
        }),
        Principal::Service(service) => Ok(Asker::Service {
            client_id: service.client_id.clone(),
        }),
        Principal::Operator(oxi) => Ok(Asker::Operator { key: oxi.key_id }),
    }
}

/// Turn a [`WorkCaller`] into `(tenant_id, Asker)` after the request body has been read, re-checking
/// access-key liveness and holder status to close slow-body revocation races.
async fn resolve_asker(
    state: &AuthRouterState,
    caller: WorkCaller,
    as_agent: Option<AsAgent>,
    default_delegation: Option<(Uuid, i64)>,
) -> Result<(Uuid, Asker), HttpAuthError> {
    match caller {
        WorkCaller::Principal(tenant) => {
            if as_agent.is_some() {
                return Err(HttpAuthError::bad_request(
                    "invalid_request",
                    "as_agent is only for agent keys",
                ));
            }
            let by = asker(state, &tenant.principal).await?;
            Ok((tenant.tenant_id, by))
        }
        WorkCaller::Agent {
            organization,
            agent,
            key,
        } => {
            let found = state
                .agents
                .agent_with_key(organization, agent, key)
                .await?;
            let now = state.clock.now();
            let live = found.is_some_and(|(agent_row, key_row)| {
                agent_row.status == AgentStatus::Active && key_row.is_live(now)
            });
            if !live {
                return Err(HttpAuthError::from(AuthError::KeyRefused));
            }
            let (delegation, generation) = match (as_agent, default_delegation) {
                (Some(as_agent), Some(target))
                    if (as_agent.delegation_id, as_agent.generation) != target =>
                {
                    return Err(HttpAuthError::forbidden(
                        "not_for_agents",
                        "an agent may revoke only its own delegation",
                    ));
                }
                (Some(as_agent), _) => (as_agent.delegation_id, as_agent.generation),
                (None, Some(target)) => target,
                (None, None) => {
                    return Err(HttpAuthError::bad_request(
                        "delegation_required",
                        "agent requests require as_agent with delegation_id and generation",
                    ));
                }
            };
            Ok((
                organization,
                Asker::Agent {
                    agent,
                    delegation,
                    generation,
                },
            ))
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentsQuery {
    /// Where the work is. Without it the whole organization is meant.
    place_id: Option<Uuid>,
}

/// Agents to choose from: `GET /v1/auth/agents`.
///
/// With `place_id` it is for whoever hands out work there (`auth.work.delegate`), without it for
/// whoever manages agents (`auth.agents.manage`).
#[utoipa::path(
    get,
    path = "/v1/auth/agents",
    tag = "work",
    security(("bearer_auth" = [])),
    params(
        ("place_id" = Option<Uuid>, Query, description = "Place where work is delegated; omit for organization-wide agent management")
    ),
    responses(
        (status = 200, description = "Agents of the organization", body = Vec<AgentView>),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_agents(
    State(state): State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    Query(query): Query<AgentsQuery>,
) -> Result<Json<Vec<AgentView>>, HttpAuthError> {
    let tenant_id = caller.tenant_id;
    let (permission, place) = match query.place_id {
        Some(place) => (auth::WORK_DELEGATE, place),
        None => (auth::AGENTS_MANAGE, tenant_id),
    };
    require_access(&state, &caller.principal, permission, place).await?;
    let agents = state.agents.agents_of(tenant_id).await?;
    Ok(Json(agents.into_iter().map(AgentView::from).collect()))
}

/// A new agent: `POST /v1/auth/agents/{agent_id}`. The caller chooses the id, so a repeated request
/// does not make a second one.
#[utoipa::path(
    post,
    path = "/v1/auth/agents/{agent_id}",
    tag = "work",
    security(("bearer_auth" = [])),
    params(
        ("agent_id" = Uuid, Path, description = "Caller-chosen identifier of the agent")
    ),
    request_body = AddAgentRequest,
    responses(
        (status = 201, description = "Agent created (or already exists with the same parameters)"),
        (status = 400, description = "Invalid agent name", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission or fresh step-up required", body = ErrorResponse),
        (status = 409, description = "Agent identifier conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn add_agent(
    State(state): State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    Path(agent_id): Path<Uuid>,
    Json(req): Json<AddAgentRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let by = asker(&state, &caller.principal).await?;
    let agent = NewAgent {
        id: agent_id,
        name: req.name,
    };
    state.agents.add_agent(caller.tenant_id, agent, by).await?;
    Ok(StatusCode::CREATED)
}

/// Stop an agent and end its work for good: `POST /v1/auth/agents/{agent_id}/disable`.
#[utoipa::path(
    post,
    path = "/v1/auth/agents/{agent_id}/disable",
    tag = "work",
    security(("bearer_auth" = [])),
    params(
        ("agent_id" = Uuid, Path, description = "Identifier of the agent to disable")
    ),
    responses(
        (status = 200, description = "Whether the agent state changed", body = ChangedResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission or fresh step-up required", body = ErrorResponse),
        (status = 404, description = "Agent not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn disable_agent(
    State(state): State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<ChangedResponse>, HttpAuthError> {
    let by = asker(&state, &caller.principal).await?;
    let changed = state
        .agents
        .disable_agent(caller.tenant_id, agent_id, by)
        .await?;
    Ok(Json(ChangedResponse { changed }))
}

/// Its earlier work does not come back: `POST /v1/auth/agents/{agent_id}/enable`.
#[utoipa::path(
    post,
    path = "/v1/auth/agents/{agent_id}/enable",
    tag = "work",
    security(("bearer_auth" = [])),
    params(
        ("agent_id" = Uuid, Path, description = "Identifier of the agent to enable")
    ),
    responses(
        (status = 200, description = "Whether the agent state changed", body = ChangedResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission or fresh step-up required", body = ErrorResponse),
        (status = 404, description = "Agent not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn enable_agent(
    State(state): State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<ChangedResponse>, HttpAuthError> {
    let by = asker(&state, &caller.principal).await?;
    let changed = state
        .agents
        .enable_agent(caller.tenant_id, agent_id, by)
        .await?;
    Ok(Json(ChangedResponse { changed }))
}

/// Hand a subject to an agent: `POST /v1/auth/work/delegations`. Only a person does it.
///
/// 201 for a new delegation, 200 for a repeated request. The delegation before it ends.
#[utoipa::path(
    post,
    path = "/v1/auth/work/delegations",
    tag = "work",
    security(("bearer_auth" = [])),
    request_body = DelegateRequest,
    responses(
        (status = 201, description = "Delegation created", body = DelegationView),
        (status = 200, description = "Repeated delegation request returned existing delegation", body = DelegationView),
        (status = 400, description = "Invalid delegation parameters or unknown permissions", body = WorkRefusedResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission or fresh confirmation required", body = WorkRefusedResponse),
        (status = 404, description = "Agent or place not found", body = WorkRefusedResponse),
        (status = 409, description = "Delegation conflict or agent disabled", body = WorkRefusedResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn delegate(
    State(state): State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    Json(req): Json<DelegateRequest>,
) -> Result<(StatusCode, Json<DelegationView>), WorkError> {
    check_subject(&req.subject)?;
    if req.permissions.len() > MAX_PERMISSIONS {
        return Err(WorkError::Other(HttpAuthError::bad_request(
            "invalid_request",
            format!("at most {MAX_PERMISSIONS} permissions may be delegated"),
        )));
    }
    if req
        .permissions
        .iter()
        .any(|code| code.len() > MAX_PERMISSION_CODE_BYTES)
    {
        return Err(WorkError::Other(HttpAuthError::bad_request(
            "invalid_request",
            format!("permission code exceeds {MAX_PERMISSION_CODE_BYTES} bytes"),
        )));
    }
    let user = caller
        .principal
        .interactive()
        .map_err(HttpAuthError::from)?;
    let order = DelegationOrder {
        id: req.id,
        subject: SubjectName::from(req.subject),
        delegator: user.person_id,
        confirmation: confirmation_of(&state, user).await?,
        session: Uuid::parse_str(&user.sid).ok(),
        agent: req.agent_id,
        permissions: req.permissions,
        expires_at: req.expires_at,
    };
    let done = state.delegations.delegate(user.tenant_id, order).await?;
    Ok((
        created_unless(done.repeated),
        Json(DelegationView::from(done.value)),
    ))
}

const fn created_unless(repeated: bool) -> StatusCode {
    if repeated {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    }
}

fn check_subject(subject: &oxi_auth_core::dto::WorkSubject) -> Result<(), AuthError> {
    subject
        .validate()
        .map_err(|err| AuthError::InvalidConfig(err.to_string()))
}

/// Take a delegation back: `POST /v1/auth/work/delegations/{delegation_id}/revoke`. A late request
/// ends nothing newer.
#[utoipa::path(
    post,
    path = "/v1/auth/work/delegations/{delegation_id}/revoke",
    tag = "work",
    security(("bearer_auth" = [])),
    params(
        ("delegation_id" = Uuid, Path, description = "Identifier of the delegation to revoke")
    ),
    request_body = RevokeDelegationRequest,
    responses(
        (status = 200, description = "Whether the delegation was revoked", body = ChangedResponse),
        (status = 400, description = "Invalid subject or generation", body = WorkRefusedResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission", body = WorkRefusedResponse),
        (status = 404, description = "Delegation not found", body = WorkRefusedResponse),
        (status = 409, description = "Delegation already ended or superseded", body = WorkRefusedResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_delegation(
    State(state): State<Arc<AuthRouterState>>,
    caller: WorkCaller,
    Path(delegation_id): Path<Uuid>,
    Json(req): Json<RevokeDelegationRequest>,
) -> Result<Json<ChangedResponse>, WorkError> {
    check_subject(&req.subject)?;
    let (tenant_id, by) = resolve_asker(
        &state,
        caller,
        req.as_agent,
        Some((delegation_id, req.generation)),
    )
    .await?;
    let subject = SubjectName::from(req.subject);
    let done = state
        .delegations
        .revoke_delegation(tenant_id, subject, delegation_id, req.generation, by)
        .await?;
    Ok(Json(ChangedResponse {
        changed: !done.repeated,
    }))
}

/// Ask for the receipt of a result: `POST /v1/auth/work/results`.
///
/// 201 when it is accepted, 200 for a repeated request, 409 `stale_parent` with `last` when the
/// subject has moved on.
#[utoipa::path(
    post,
    path = "/v1/auth/work/results",
    tag = "work",
    security(("bearer_auth" = [])),
    request_body = AcceptResultRequest,
    responses(
        (status = 201, description = "Result accepted and receipt issued", body = ReceiptView),
        (status = 200, description = "Repeated command returned existing receipt", body = ReceiptView),
        (status = 400, description = "Invalid command, parent, or result key", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission or fresh confirmation required", body = WorkRefusedResponse),
        (status = 409, description = "Stale parent state or conflicting command", body = WorkRefusedResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn accept_result(
    State(state): State<Arc<AuthRouterState>>,
    caller: WorkCaller,
    Json(req): Json<AcceptResultRequest>,
) -> Result<(StatusCode, Json<ReceiptView>), WorkError> {
    check_subject(&req.subject)?;
    if req.parent.as_ref().is_some_and(|parent| parent.number < 1) {
        return Err(WorkError::Other(HttpAuthError::bad_request(
            "invalid_key",
            "parent number must be at least 1",
        )));
    }
    let (tenant_id, by) = resolve_asker(&state, caller, req.as_agent, None).await?;
    let command = req.command()?;
    let subject = SubjectName::from(req.subject);
    let done = state
        .delegations
        .accept_result(tenant_id, subject, &req.permission, command, by)
        .await?;
    Ok((
        created_unless(done.repeated),
        Json(ReceiptView::from(done.value)),
    ))
}

/// May the caller do this with the subject now: `POST /v1/auth/work/check`. 204 when they may.
#[utoipa::path(
    post,
    path = "/v1/auth/work/check",
    tag = "work",
    security(("bearer_auth" = [])),
    request_body = CheckWorkRequest,
    responses(
        (status = 204, description = "Caller is permitted to perform the work"),
        (status = 400, description = "Invalid subject or permission", body = WorkRefusedResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Not permitted or fresh confirmation required", body = WorkRefusedResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn check_work(
    State(state): State<Arc<AuthRouterState>>,
    caller: WorkCaller,
    Json(req): Json<CheckWorkRequest>,
) -> Result<StatusCode, WorkError> {
    check_subject(&req.subject)?;
    let (tenant_id, by) = resolve_asker(&state, caller, req.as_agent, None).await?;
    let subject = SubjectName::from(req.subject);
    state
        .delegations
        .may_work(tenant_id, subject, &req.permission, by)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Receipts a reader has missed: `GET /v1/auth/work/receipts`.
#[utoipa::path(
    get,
    path = "/v1/auth/work/receipts",
    tag = "work",
    security(("bearer_auth" = [])),
    params(ReceiptsQuery),
    responses(
        (status = 200, description = "Receipts after the caller's applied state", body = ReceiptsResponse),
        (status = 400, description = "Invalid subject or cursor parameters", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Insufficient permission", body = WorkRefusedResponse),
        (status = 409, description = "Applied state chain differs from stored history", body = WorkRefusedResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn receipts(
    State(state): State<Arc<AuthRouterState>>,
    caller: WorkCaller,
    Query(query): Query<ReceiptsQuery>,
) -> Result<Json<ReceiptsResponse>, WorkError> {
    if matches!(caller, WorkCaller::Agent { .. }) {
        return Err(WorkError::Other(HttpAuthError::forbidden(
            "not_for_agents",
            "an agent may not read receipts",
        )));
    }
    let (tenant_id, by) = resolve_asker(&state, caller, None, None).await?;
    let applied = match (query.after_number, query.after_state) {
        (None, None) => None,
        (Some(number), Some(state)) => {
            if number < 1 {
                return Err(WorkError::Other(HttpAuthError::bad_request(
                    "invalid_key",
                    "after_number must be at least 1",
                )));
            }
            Some(AcceptedState {
                number,
                state: StateKey::try_from(state.as_str())?,
            })
        }
        _ => {
            return Err(WorkError::Other(HttpAuthError::bad_request(
                "invalid_key",
                "after_number and after_state come together",
            )));
        }
    };
    let limit = query.limit.unwrap_or(USUAL_PAGE).clamp(1, LONGEST_PAGE);
    let subject = SubjectName {
        place: query.place_id,
        kind: query.kind,
        id: query.id,
    };
    subject
        .validate()
        .map_err(|err| AuthError::InvalidConfig(err.to_string()))?;
    let page = state
        .delegations
        .receipts_after(tenant_id, subject, applied, limit, by)
        .await?;
    Ok(Json(ReceiptsResponse {
        receipts: page.receipts.into_iter().map(ReceiptView::from).collect(),
        reached: page.reached.map(WorkState::from),
        last: page.last.map(WorkState::from),
    }))
}
