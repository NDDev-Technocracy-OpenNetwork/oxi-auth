//! Joining two records of one person and undoing a merge.
//!
//! Who asks is told by the caller themself: if the caller is one of the two records, they merge
//! their own records with two fresh sessions (`Authorization` and `second_access_token`); otherwise
//! they act as an administrator of their organization. Unknown numbers answer identically to
//! foreign ones so no caller can probe whether a person or a merge exists.

mod access;
pub(crate) mod confirmation;
mod view;

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::AuthAuditAction;
use oxi_auth_core::dto::{
    ErrorResponse, ExecuteMergeRequest, ExecuteSeparationRequest, MergeConfirmFrom,
    MergeHistoryResponse, MergePlanResponse, MergeResponse, PlanMergeRequest,
    SeparationPlanResponse, SeparationResponse,
};
use oxi_auth_core::merge::{Consent, MergeError, Unsettled};
use oxi_auth_core::one_time::{CodeChannel, CodeClaim, CodePurpose, check_code};
use oxi_auth_core::ports::{Actor, MergeAgreement, MergeAsker, MergeOrder, MergeStore};
use oxi_auth_core::rights::{Confirmation, DenialAnswer};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use self::access::{
    CallerRole, enforce_merge_rate_limit, ensure_admin_here, handle_merge_error,
    record_merge_code_failure, resolve_merge_asker, resolve_separation_asker,
};
use self::confirmation::request_confirmation;
use self::view::{history_entry, plan_response, separation_plan_response, split_organizations};
use crate::error::HttpAuthError;
use crate::extractors::{InteractiveUserExtractor, OptionalPeerAddr};
use crate::state::AuthRouterState;

const PLAN_PATH: &str = "/v1/auth/merges/plan";
const CONFIRMATION_PATH: &str = "/v1/auth/merges/confirmation";
const MERGES_PATH: &str = "/v1/auth/merges";
const SEPARATION_PLAN_PATH: &str = "/v1/auth/merges/{id}/separation/plan";
const SEPARATION_PATH: &str = "/v1/auth/merges/{id}/separation";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(PLAN_PATH, post(plan_merge))
        .route(CONFIRMATION_PATH, post(request_confirmation))
        .route(MERGES_PATH, get(list_merges).post(execute_merge))
        .route(SEPARATION_PLAN_PATH, post(plan_separation))
        .route(SEPARATION_PATH, post(execute_separation))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct ListQuery {
    #[serde(default)]
    person: Option<Uuid>,
}

/// Preview a merge: `POST /v1/auth/merges/plan`.
#[utoipa::path(
    post,
    path = "/v1/auth/merges/plan",
    tag = "merges",
    security(("bearer_auth" = [])),
    request_body = PlanMergeRequest,
    responses(
        (status = 200, description = "Preview of the merge plan", body = MergePlanResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Rights or confirmation missing", body = ErrorResponse),
        (status = 409, description = "Records cannot be merged", body = ErrorResponse),
        (status = 503, description = "Policy check or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn plan_merge(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    Json(req): Json<PlanMergeRequest>,
) -> Result<Json<MergePlanResponse>, HttpAuthError> {
    let now = state.clock.now();
    enforce_merge_rate_limit(&state, &caller, peer, &headers, PLAN_PATH, now).await?;
    let (by, role) = resolve_merge_asker(
        &state,
        &caller,
        req.kept,
        req.gone,
        req.second_access_token.as_ref(),
        now,
    )
    .await?;
    let order = MergeOrder {
        kept: req.kept,
        gone: req.gone,
        by,
    };
    let judged = match state.merges.plan_merge(order, &state.merge_policy).await {
        Ok(judged) => judged,
        Err(err) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                err,
                now,
            )
            .await);
        }
    };
    let confirmation_needed = match judged.verdict() {
        Ok(()) => None,
        Err(Unsettled::NeedsConfirmation(from)) => Some(MergeConfirmFrom::from(from)),
        Err(other) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                MergeError::from(other).into(),
                now,
            )
            .await);
        }
    };
    Ok(Json(plan_response(
        judged.draft(),
        confirmation_needed,
        role,
        caller.tenant_id,
    )))
}

/// Execute a merge: `POST /v1/auth/merges`.
#[utoipa::path(
    post,
    path = "/v1/auth/merges",
    tag = "merges",
    security(("bearer_auth" = [])),
    request_body = ExecuteMergeRequest,
    responses(
        (status = 200, description = "Records merged", body = MergeResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid token, session, or confirmation code", body = ErrorResponse),
        (status = 403, description = "Rights or confirmation missing", body = ErrorResponse),
        (status = 409, description = "Plan outdated or records cannot be merged", body = ErrorResponse),
        (status = 503, description = "Policy check or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn execute_merge(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    Json(req): Json<ExecuteMergeRequest>,
) -> Result<Json<MergeResponse>, HttpAuthError> {
    let now = state.clock.now();
    enforce_merge_rate_limit(&state, &caller, peer, &headers, MERGES_PATH, now).await?;
    if req.confirmations.len() > 2 {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "at most two confirmation codes may be supplied",
        ));
    }
    let (by, role) = resolve_merge_asker(
        &state,
        &caller,
        req.kept,
        req.gone,
        req.second_access_token.as_ref(),
        now,
    )
    .await?;
    let order = MergeOrder {
        kept: req.kept,
        gone: req.gone,
        by,
    };

    let mut consents = Vec::with_capacity(req.confirmations.len());
    if !req.confirmations.is_empty() {
        // Check rights and plan freshness before spending one-time confirmation codes so a
        // stranger cannot burn a holder's attempts.
        let judged = match state
            .merges
            .plan_merge(order.clone(), &state.merge_policy)
            .await
        {
            Ok(judged) => judged,
            Err(err) => {
                return Err(handle_merge_error(
                    &state,
                    &caller,
                    role,
                    AuthAuditAction::MemberRecordsJoined,
                    err,
                    now,
                )
                .await);
            }
        };
        if judged.draft().fingerprint() != &req.fingerprint {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                MergeError::Outdated.into(),
                now,
            )
            .await);
        }
        match judged.verdict() {
            Err(Unsettled::NeedsConfirmation(_)) => {
                for confirmation in &req.confirmations {
                    let code = match check_code(
                        &*state.one_time,
                        &confirmation.challenge_id,
                        CodeChannel::Email,
                        CodePurpose::MergeConfirmation,
                        &confirmation.code,
                        state.pseudonym_salt.expose_secret().as_bytes(),
                        now,
                    )
                    .await
                    {
                        Ok(code) => code,
                        Err(AuthError::InvalidEmailOtp) => {
                            record_merge_code_failure(&state, &caller, now);
                            return Err(AuthError::InvalidEmailOtp.into());
                        }
                        Err(err) => return Err(err.into()),
                    };
                    match code.claim {
                        Some(CodeClaim::MergeConfirmation { record, plan })
                            if code.tenant_id == caller.tenant_id
                                && code.person_id == Some(record)
                                && plan == req.fingerprint
                                && (record == req.kept || record == req.gone) =>
                        {
                            consents.push(Consent { record, plan });
                        }
                        _ => {
                            record_merge_code_failure(&state, &caller, now);
                            return Err(AuthError::InvalidEmailOtp.into());
                        }
                    }
                }
            }
            Ok(()) => {}
            Err(other) => {
                return Err(handle_merge_error(
                    &state,
                    &caller,
                    role,
                    AuthAuditAction::MemberRecordsJoined,
                    MergeError::from(other).into(),
                    now,
                )
                .await);
            }
        }
    }

    let agreement = MergeAgreement {
        shown: req.fingerprint,
        consents,
        undo_for: state.merge_undo_for,
    };
    let merged = match state
        .merges
        .merge(order, agreement, &state.merge_policy)
        .await
    {
        Ok(merged) => merged,
        Err(err) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                err,
                now,
            )
            .await);
        }
    };
    let (organizations, other_organizations) =
        split_organizations(merged.organizations(), role, caller.tenant_id);
    Ok(Json(MergeResponse {
        id: merged.record.id,
        number: merged.record.number,
        kept: merged.record.kept,
        gone: merged.record.gone,
        merged_at: merged.record.merged_at,
        undo_until: merged.record.undo_until,
        organizations,
        other_organizations,
    }))
}

/// List merges of a person: `GET /v1/auth/merges`.
///
/// For oneself, returns all merges in the person's chain. For an administrator, returns only the
/// merges this administrator has the right to separate; an unknown person yields an empty list,
/// identical to a foreign person.
#[utoipa::path(
    get,
    path = "/v1/auth/merges",
    tag = "merges",
    security(("bearer_auth" = [])),
    params(ListQuery),
    responses(
        (status = 200, description = "Merge history visible to the caller", body = MergeHistoryResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing administrator rights", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_merges(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Result<Json<MergeHistoryResponse>, HttpAuthError> {
    let now = state.clock.now();
    enforce_merge_rate_limit(&state, &caller, peer, &headers, MERGES_PATH, now).await?;
    let target = query.person.unwrap_or(caller.person_id);
    if target == caller.person_id {
        let merges = state.merges.merges_of(caller.person_id).await?;
        return Ok(Json(MergeHistoryResponse {
            merges: merges.into_iter().map(history_entry).collect(),
        }));
    }

    ensure_admin_here(
        &state,
        &caller,
        AuthAuditAction::MemberRecordsSeparated,
        now,
    )
    .await?;
    let all = state.merges.merges_of(target).await?;
    let mut visible = Vec::new();
    for entry in all {
        let by = MergeAsker::Administrator {
            actor: Actor {
                person_id: caller.person_id,
                confirmation: Confirmation::Fresh,
                session: caller.sid.parse().ok(),
            },
            second_factor: caller.has_verified_mfa(),
        };
        match state.merges.plan_separation(entry.id, by).await {
            Ok(_) => visible.push(history_entry(entry)),
            Err(AuthError::Denied(denial))
                if denial.for_caller() == DenialAnswer::ConfirmationRequired =>
            {
                return Err(handle_merge_error(
                    &state,
                    &caller,
                    CallerRole::Administrator,
                    AuthAuditAction::MemberRecordsSeparated,
                    AuthError::Denied(denial),
                    now,
                )
                .await);
            }
            Err(_) => {}
        }
    }
    Ok(Json(MergeHistoryResponse { merges: visible }))
}

/// Preview undoing a merge: `POST /v1/auth/merges/{id}/separation/plan`.
#[utoipa::path(
    post,
    path = "/v1/auth/merges/{id}/separation/plan",
    tag = "merges",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Merge identifier")),
    responses(
        (status = 200, description = "Preview of undoing the merge", body = SeparationPlanResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing rights to separate", body = ErrorResponse),
        (status = 409, description = "Merge cannot be separated", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn plan_separation(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    Path(merge_id): Path<Uuid>,
) -> Result<Json<SeparationPlanResponse>, HttpAuthError> {
    let now = state.clock.now();
    enforce_merge_rate_limit(&state, &caller, peer, &headers, SEPARATION_PLAN_PATH, now).await?;
    let (by, role) = resolve_separation_asker(&state, &caller, merge_id, now).await?;
    let undo = match state.merges.plan_separation(merge_id, by).await {
        Ok(undo) => undo,
        Err(err) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsSeparated,
                err,
                now,
            )
            .await);
        }
    };
    Ok(Json(separation_plan_response(
        merge_id,
        &undo,
        role,
        caller.tenant_id,
    )))
}

/// Execute undoing a merge: `POST /v1/auth/merges/{id}/separation`.
#[utoipa::path(
    post,
    path = "/v1/auth/merges/{id}/separation",
    tag = "merges",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Merge identifier")),
    request_body = ExecuteSeparationRequest,
    responses(
        (status = 200, description = "Merge separated", body = SeparationResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing rights to separate", body = ErrorResponse),
        (status = 409, description = "Plan outdated or merge cannot be separated", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn execute_separation(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    Path(merge_id): Path<Uuid>,
    Json(req): Json<ExecuteSeparationRequest>,
) -> Result<Json<SeparationResponse>, HttpAuthError> {
    let now = state.clock.now();
    enforce_merge_rate_limit(&state, &caller, peer, &headers, SEPARATION_PATH, now).await?;
    let (by, role) = resolve_separation_asker(&state, &caller, merge_id, now).await?;
    let separated = match state.merges.separate(merge_id, by, req.fingerprint).await {
        Ok(separated) => separated,
        Err(err) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsSeparated,
                err,
                now,
            )
            .await);
        }
    };
    let (organizations, other_organizations) =
        split_organizations(separated.organizations(), role, caller.tenant_id);
    Ok(Json(SeparationResponse {
        merge_id: separated.event.merge,
        kept: separated.event.kept,
        gone: separated.event.gone,
        separated_at: separated.event.separated_at,
        organizations,
        other_organizations,
    }))
}
