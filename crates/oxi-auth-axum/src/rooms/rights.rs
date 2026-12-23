//! Checking rights: `POST /v1/auth/can` for separate services and UI, and `GET /v1/auth/rights`
//! for the caller's own permissions at a place.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditEntry, Authorship};
use oxi_auth_core::delegation::Actor;
use oxi_auth_core::dto::{
    CanAnswer, CanRequest, CanResponse, ErrorResponse, MAX_CAN_QUESTIONS, RightsResponse,
};
use oxi_auth_core::ports::{AuditStore, RoleStore, SessionStore};
use oxi_auth_core::principal::{InteractiveUser, Principal};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::{Access, Confirmation, DenialAnswer, Question, auth};
use oxi_auth_core::secret::{ct_eq_str, domain_hash_hex};
use oxi_auth_verify_core::PrincipalKind as TokenKind;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::access::{require_access, require_access_actor};
use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, InteractiveUserExtractor, RequireTenant, confirmation_of};
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::state::AuthRouterState;

const CAN_PATH: &str = "/v1/auth/can";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(CAN_PATH, post(can))
        .route("/v1/auth/rights", get(my_rights))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct PlaceQuery {
    #[serde(default)]
    place_id: Option<Uuid>,
}

/// Answer up to 50 permission questions in a single read transaction, for HTTP (`POST /v1/auth/can`)
/// or directly from an embedded project without network overhead.
///
/// - A service caller (via JWT or service access key) must hold `auth.rights.ask` and supply
///   `subject_token` of an interactive session in the same organization. Revoked, expired, locked,
///   foreign, or invalid tokens all answer identically with `active: false`.
/// - Operator through the operator door with `X-Tenant-Id` and `subject_token` inspects any subject
///   of that organization without writing to the client's audit log.
/// - An interactive caller omitting `subject_token` asks about themselves.
pub async fn check_can(
    state: &AuthRouterState,
    caller: &AuthPrincipal,
    req: &CanRequest,
) -> Result<CanResponse, HttpAuthError> {
    let now = state.clock.now();
    let (subject, caller_actor, caller_session, target_person) =
        match (&caller.principal, req.subject_token.as_deref()) {
            (Principal::Service(_) | Principal::Operator(_), None) => {
                require_access(state, caller, auth::RIGHTS_ASK, caller.tenant_id()).await?;
                return Err(HttpAuthError::bad_request(
                    "missing_subject_token",
                    "a service or Operator must provide subject_token",
                ));
            }
            (_, Some(token)) => {
                let caller_actor =
                    require_access_actor(state, caller, auth::RIGHTS_ASK, caller.tenant_id())
                        .await?;
                if req.questions.is_empty() || req.questions.len() > MAX_CAN_QUESTIONS {
                    return Err(HttpAuthError::bad_request(
                        "invalid_questions",
                        format!("provide between 1 and {MAX_CAN_QUESTIONS} questions"),
                    ));
                }
                let Some(subject) =
                    resolve_subject_token(state, caller.tenant_id(), token, now).await?
                else {
                    return Ok(inactive());
                };
                let (session, target) = match &caller.principal {
                    Principal::Interactive(user) => (
                        Uuid::parse_str(&user.sid).ok(),
                        (user.person_id != subject.person_id).then_some(subject.person_id),
                    ),
                    Principal::Service(_) | Principal::Operator(_) => {
                        (None, Some(subject.person_id))
                    }
                };
                (subject, caller_actor, session, target)
            }
            (Principal::Interactive(user), None) => {
                if !user.active {
                    return Ok(inactive());
                }
                if user.locked {
                    return Err(HttpAuthError::from(AuthError::SessionLocked));
                }
                if req.questions.is_empty() || req.questions.len() > MAX_CAN_QUESTIONS {
                    return Err(HttpAuthError::bad_request(
                        "invalid_questions",
                        format!("provide between 1 and {MAX_CAN_QUESTIONS} questions"),
                    ));
                }
                let session = Uuid::parse_str(&user.sid).ok();
                (
                    user.clone(),
                    Actor::Person {
                        person: user.person_id,
                    },
                    session,
                    None,
                )
            }
        };

    let mut seen = BTreeSet::new();
    let places: Vec<Uuid> = req
        .questions
        .iter()
        .map(|q| q.place_id)
        .filter(|id| seen.insert(*id))
        .collect();
    let held = state
        .roles
        .rights_of(subject.tenant_id, subject.person_id, places, now)
        .await?;
    let catalog = state.roles.catalog();
    let mut cached_confirmation: Option<Confirmation> = None;
    let mut answers = Vec::with_capacity(req.questions.len());

    for question in &req.questions {
        let mut access = held.check(
            &catalog,
            Question {
                permission: &question.permission,
                place: question.place_id,
                confirmation: cached_confirmation.unwrap_or(Confirmation::Absent),
            },
        );
        if let Access::Denied(ref denial) = access
            && denial.for_caller() == DenialAnswer::ConfirmationRequired
            && cached_confirmation.is_none()
        {
            let confirmed = match confirmation_of(state, &subject).await {
                Ok(confirmed) => confirmed,
                Err(err)
                    if req.subject_token.is_some()
                        && err.code == AuthError::SessionRevoked.code() =>
                {
                    return Ok(inactive());
                }
                Err(err) => return Err(err),
            };
            cached_confirmation = Some(confirmed);
            if confirmed == Confirmation::Fresh {
                access = held.check(
                    &catalog,
                    Question {
                        permission: &question.permission,
                        place: question.place_id,
                        confirmation: Confirmation::Fresh,
                    },
                );
            }
        }
        match access {
            Access::Allowed(_) => answers.push(CanAnswer {
                allowed: true,
                reason: None,
            }),
            Access::Denied(denial) => {
                if let Authorship::Recorded(actor) = Authorship::from(&caller_actor) {
                    let mut entry = AuditEntry::right_refused(
                        subject.tenant_id,
                        actor,
                        &question.permission,
                        question.place_id,
                        &denial,
                        held.at,
                    )
                    .in_session(caller_session);
                    if let Some(target) = target_person {
                        entry = entry.done_to(target);
                    }
                    state.audit.record_refusal(entry);
                }
                answers.push(CanAnswer {
                    allowed: false,
                    reason: Some(denial.for_caller().code().to_owned()),
                });
            }
        }
    }

    Ok(CanResponse {
        active: true,
        person_id: Some(subject.person_id),
        membership_id: Some(subject.membership_id),
        answers,
    })
}

/// `POST /v1/auth/can`.
#[utoipa::path(
    post,
    path = "/v1/auth/can",
    tag = "rights",
    security(("bearer_auth" = [])),
    request_body = CanRequest,
    responses(
        (status = 200, description = "Permission evaluation results", body = CanResponse),
        (status = 400, description = "Missing subject_token or invalid question count", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.rights.ask permission", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn can(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        principal: caller, ..
    }: RequireTenant,
    Json(req): Json<CanRequest>,
) -> Result<Json<CanResponse>, HttpAuthError> {
    let rate_limit = match &caller.principal {
        Principal::Interactive(user) => Some((
            format!("can:person:{}:{}", user.tenant_id, user.person_id),
            RateLimitPolicy::rights_can_interactive_default(),
        )),
        Principal::Service(service) => {
            let client_hash =
                domain_hash_hex("oxi-auth.rl-bucket.v1", service.client_id.as_bytes());
            Some((
                format!("can:service:{}:{client_hash}", service.tenant_id),
                RateLimitPolicy::rights_can_service_default(),
            ))
        }
        // Operator reaches this route only through the local operator door and writes nothing to
        // the client's audit or refusal log.
        Principal::Operator(_) => None,
    };
    if let Some((bucket_key, policy)) = rate_limit {
        enforce_rate_limit(
            &state,
            &bucket_key,
            policy,
            Some(caller.tenant_id()),
            CAN_PATH,
            state.clock.now(),
        )
        .await?;
    }
    check_can(&state, &caller, &req).await.map(Json)
}

/// `GET /v1/auth/rights`: effective permissions of the signed-in user at a place (defaulting to
/// the place of the session).
#[utoipa::path(
    get,
    path = "/v1/auth/rights",
    tag = "rights",
    security(("bearer_auth" = [])),
    params(PlaceQuery),
    responses(
        (status = 200, description = "Effective permissions of the caller at the place", body = RightsResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 404, description = "Place not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn my_rights(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Query(query): Query<PlaceQuery>,
) -> Result<Json<RightsResponse>, HttpAuthError> {
    let place = query.place_id.unwrap_or(user.place_id);
    let now = state.clock.now();
    let held = state
        .roles
        .rights_of(user.tenant_id, user.person_id, vec![place], now)
        .await?;
    if held.places.path_of(place).is_none() {
        return Err(HttpAuthError::from(AuthError::NotFound(
            "there is no such place".to_owned(),
        )));
    }
    let place_closed = held.places.closed_by(place).is_some();
    let catalog = state.roles.catalog();
    let rights = held.rights(&catalog);
    let permissions = rights.permissions_at(&held.places, place);
    let is_owner =
        !place_closed && held.rows.is_active() && held.rows.owner_rows(held.at).next().is_some();
    Ok(Json(RightsResponse {
        place_id: place,
        is_owner,
        place_closed,
        permissions,
    }))
}

async fn resolve_subject_token(
    state: &AuthRouterState,
    expected_tenant: Uuid,
    token: &str,
    now: DateTime<Utc>,
) -> Result<Option<InteractiveUser>, HttpAuthError> {
    let Ok(claims) = state.jwt.verify_access_token(token, now) else {
        return Ok(None);
    };
    if claims.principal_kind != TokenKind::Interactive {
        return Ok(None);
    }
    let Ok(token_tenant) = Uuid::parse_str(&claims.tenant_id) else {
        return Ok(None);
    };
    if token_tenant != expected_tenant {
        return Ok(None);
    }
    let Some(session_id) = claims.sid.as_deref().and_then(|sid| sid.parse().ok()) else {
        return Ok(None);
    };
    let Some(session) = state
        .sessions
        .check_session(expected_tenant, session_id, now)
        .await?
    else {
        return Ok(None);
    };
    if session.person_id.to_string() != claims.sub || session.locked_at.is_some() {
        return Ok(None);
    }
    if let Some(bound_jkt) = session.dpop_jkt.as_deref()
        && !claims
            .cnf_jkt
            .as_deref()
            .is_some_and(|presented| ct_eq_str(bound_jkt, presented))
    {
        return Ok(None);
    }
    Ok(Some(InteractiveUser {
        person_id: session.person_id,
        tenant_id: expected_tenant,
        membership_id: session.membership_id,
        place_id: session.place_id,
        sid: session.id.to_string(),
        client_id: claims.client_id,
        auth_time: session.authenticated_at,
        confirmed_at: session.confirmed_at,
        amr: session.methods,
        membership_ver: session.membership_version,
        active: true,
        locked: false,
    }))
}

const fn inactive() -> CanResponse {
    CanResponse {
        active: false,
        person_id: None,
        membership_id: None,
        answers: Vec::new(),
    }
}
