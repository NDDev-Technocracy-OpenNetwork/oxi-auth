//! Organization members: listing, member cards, counter onboarding, lifecycle actions, and
//! employee-assisted account recovery.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditOutcome, AuditResult, AuthAuditAction, AuthAuditEvent,
    Detail,
};
use oxi_auth_core::contact::{Contact, ContactKind, Email};
use oxi_auth_core::dto::{
    ContactResponse, ErrorResponse, MemberCardResponse, MemberListResponse, MemberRoleResponse,
    OnboardMemberRequest, OnboardMemberResponse, RecoverMemberContactRequest,
    RecoverMemberContactResponse,
};
use oxi_auth_core::invitation::new_invitation_token;
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::ports::{
    Actor, AuditStore, ContactStore, CounterOnboarding, InvitationStore, MemberFilter,
    MemberSummary, MembershipStore, PeopleStore, PlaceStore, RecoveryStore, RoleStore,
};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::recovery::{ContactReplacement, Helper};
use oxi_auth_core::rights::{Confirmation, MembershipStatus, Question, Source, auth};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use super::invitations::{
    InvitationLetter, build_place_tree, parse_session_uuid, record_permission_refusal,
    require_mail_configured, resolve_expiry, send_invitation_letter, subtree_of,
    validate_display_name,
};
use super::recovery::start_replacement_with_audit;
use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{
    AuthPrincipal, RequireFreshAuth, RequireTenant, TENANT_HEADER, confirmation_of,
};
use crate::http_hardening::has_control_byte;
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::codes::CODE_TTL;
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const MEMBERS_PATH: &str = "/v1/auth/members";
const MEMBER_PATH: &str = "/v1/auth/members/{membership_id}";
const ONBOARD_PATH: &str = "/v1/auth/members/onboard";
const SUSPEND_PATH: &str = "/v1/auth/members/{membership_id}/suspend";
const RESUME_PATH: &str = "/v1/auth/members/{membership_id}/resume";
const END_PATH: &str = "/v1/auth/members/{membership_id}/end";
const SIGN_OUT_PATH: &str = "/v1/auth/members/{membership_id}/sign-out";
const RECOVER_CONTACT_PATH: &str = "/v1/auth/members/{membership_id}/recover-contact";
const CONFIRM_RECOVERY_PATH: &str = "/v1/auth/members/{membership_id}/confirm-recovery";

const DEFAULT_PAGE_LIMIT: u16 = 50;
const MAX_PAGE_LIMIT: u16 = 200;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(MEMBERS_PATH, get(list_members))
        .route(ONBOARD_PATH, post(onboard_member))
        .route(MEMBER_PATH, get(member_card))
        .route(SUSPEND_PATH, post(suspend_member))
        .route(RESUME_PATH, post(resume_member))
        .route(END_PATH, post(end_member))
        .route(SIGN_OUT_PATH, post(sign_out_member))
        .route(RECOVER_CONTACT_PATH, post(recover_member_contact))
        .route(CONFIRM_RECOVERY_PATH, post(confirm_member_recovery))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct MemberListQuery {
    #[serde(default)]
    place_id: Option<Uuid>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    after: Option<Uuid>,
    #[serde(default)]
    limit: Option<u16>,
}

/// `GET /v1/auth/members`: list members of the organization with optional place and status filters.
#[utoipa::path(
    get,
    path = "/v1/auth/members",
    tag = "members",
    security(("bearer_auth" = [])),
    params(MemberListQuery),
    responses(
        (status = 200, description = "Page of visible organization members", body = MemberListResponse),
        (status = 400, description = "Invalid status filter", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.view permission", body = ErrorResponse),
        (status = 404, description = "Place not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_members(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Query(query): Query<MemberListQuery>,
) -> Result<Json<MemberListResponse>, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let status = parse_status_filter(query.status.as_deref())?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);

    let places = state.places.places_of(user.tenant_id).await?;
    let tree = build_place_tree(&places)?;
    let all_ids: Vec<Uuid> = places.iter().map(|place| place.row.path.place()).collect();
    let held = state
        .roles
        .rights_of(user.tenant_id, user.person_id, all_ids, now)
        .await?;
    let catalog = state.roles.catalog();
    let allowed: BTreeSet<Uuid> = held
        .rights(&catalog)
        .places_with(&tree, auth::MEMBERS_VIEW)
        .into_iter()
        .collect();

    let place_filter: Option<Vec<Uuid>> = if let Some(place_id) = query.place_id {
        if !allowed.contains(&place_id) {
            require_access(&state, &tenant.principal, auth::MEMBERS_VIEW, place_id).await?;
        }
        if place_id == user.tenant_id {
            None
        } else {
            Some(
                subtree_of(&places, place_id)
                    .into_iter()
                    .filter(|id| allowed.contains(id))
                    .collect(),
            )
        }
    } else if allowed.contains(&user.tenant_id) {
        None
    } else if allowed.is_empty() {
        require_access(
            &state,
            &tenant.principal,
            auth::MEMBERS_VIEW,
            user.tenant_id,
        )
        .await?;
        Some(Vec::new())
    } else {
        Some(allowed.iter().copied().collect())
    };

    let fetch_limit = limit.saturating_add(1);
    let mut rows = state
        .memberships
        .list_members(
            user.tenant_id,
            MemberFilter {
                places: place_filter,
                status,
                after: query.after,
                limit: fetch_limit,
            },
            now,
        )
        .await?;
    let has_more = rows.len() > usize::from(limit);
    if has_more {
        rows.truncate(usize::from(limit));
    }
    let next_after = if has_more {
        rows.last().map(|row| row.member.membership_id)
    } else {
        None
    };
    let members = rows
        .into_iter()
        .map(|mut summary| {
            summary
                .assignments
                .retain(|assignment| allowed.contains(&assignment.place_id));
            member_card_response(summary, None)
        })
        .collect();
    Ok(Json(MemberListResponse {
        members,
        next_after,
    }))
}

/// `GET /v1/auth/members/{membership_id}`: member card with roles and (for non-ended memberships)
/// sign-in contacts.
#[utoipa::path(
    get,
    path = "/v1/auth/members/{membership_id}",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 200, description = "Member card with visible roles and contacts", body = MemberCardResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission to view this member", body = ErrorResponse),
        (status = 404, description = "Membership not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn member_card(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(membership_id): Path<Uuid>,
) -> Result<Json<MemberCardResponse>, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let places = state.places.places_of(user.tenant_id).await?;
    let tree = build_place_tree(&places)?;
    let all_ids: Vec<Uuid> = places.iter().map(|place| place.row.path.place()).collect();
    let held = state
        .roles
        .rights_of(user.tenant_id, user.person_id, all_ids, now)
        .await?;
    let catalog = state.roles.catalog();
    let allowed: BTreeSet<Uuid> = held
        .rights(&catalog)
        .places_with(&tree, auth::MEMBERS_VIEW)
        .into_iter()
        .collect();
    if allowed.is_empty() {
        require_access(
            &state,
            &tenant.principal,
            auth::MEMBERS_VIEW,
            user.tenant_id,
        )
        .await?;
    }

    let mut summary = state
        .memberships
        .find_member_by_id(user.tenant_id, membership_id, now)
        .await?
        .ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;

    let can_see = allowed.contains(&user.tenant_id)
        || summary
            .assignments
            .iter()
            .any(|assignment| allowed.contains(&assignment.place_id));
    if !can_see {
        record_permission_refusal(
            &state,
            user.tenant_id,
            user.person_id,
            parse_session_uuid(&user.sid),
            auth::MEMBERS_VIEW,
            user.tenant_id,
            now,
        )
        .await;
        return Err(HttpAuthError::forbidden(
            "permission_missing",
            "missing permission to view this member",
        ));
    }
    summary
        .assignments
        .retain(|assignment| allowed.contains(&assignment.place_id));

    let contacts = if summary.member.status == MembershipStatus::Ended {
        None
    } else {
        let in_full = matches!(confirmation_of(&state, &user).await?, Confirmation::Fresh);
        let stored = state.contacts.contacts_of(summary.member.person_id).await?;
        let shown: Vec<ContactResponse> = stored
            .into_iter()
            .filter(|contact| contact.used_for == EntranceUse::SignIn)
            .map(|contact| contact_response(&contact, in_full))
            .collect();
        Some(shown)
    };

    Ok(Json(member_card_response(summary, contacts)))
}

/// `POST /v1/auth/members/onboard`: start onboarding a person at the counter.
///
/// Creates a server-side unfinished registration (backed by an invitation when `role_id` is given)
/// and sends the invitation/confirmation link to `email`. Never overwrites an existing account or
/// verified contact, never reveals whether the address exists in another organization, and never
/// grants rights above the employee's own.
#[utoipa::path(
    post,
    path = "/v1/auth/members/onboard",
    tag = "members",
    security(("bearer_auth" = [])),
    request_body = OnboardMemberRequest,
    responses(
        (status = 201, description = "Counter onboarding started and confirmation link sent", body = OnboardMemberResponse),
        (status = 400, description = "Invalid email, display name, or expiry", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.invite, handout rule violation, or owner role forbidden", body = ErrorResponse),
        (status = 404, description = "Place or role not found", body = ErrorResponse),
        (status = 409, description = "Person is already a member of this organization", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail or database backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn onboard_member(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    site: CurrentSite,
    Json(req): Json<OnboardMemberRequest>,
) -> Result<(StatusCode, Json<OnboardMemberResponse>), HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let site = site.known()?;
    let now = state.clock.now();
    require_mail_configured(&state)?;
    enforce_rate_limit(
        &state,
        &format!("onboard:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        ONBOARD_PATH,
        now,
    )
    .await?;

    let email = Email::parse(&req.email).map_err(AuthError::from)?;
    let display_name = validate_display_name(req.display_name)?;
    let expires_at = resolve_expiry(now, req.expires_in_secs, req.expires_at)?;
    let locale_str = req.locale.as_ref().map(|lang| lang.as_str().to_owned());

    // Check permission before checking existing membership so unauthorized callers learn nothing.
    require_access(
        &state,
        &tenant.principal,
        auth::MEMBERS_INVITE,
        req.place_id,
    )
    .await?;

    // Refuse onboarding someone who is already a live/suspended member of THIS organization.
    // Never look up or modify verified contacts belonging to other organizations.
    let existing_here = state
        .memberships
        .find_member_by_contact(user.tenant_id, &Contact::from(email.clone()))
        .await?;
    if existing_here.is_some_and(|member| member.status != MembershipStatus::Ended) {
        return Err(HttpAuthError::conflict(
            "conflict",
            "the person is a member of this organization already",
        ));
    }

    let (raw_token, token_hash) = new_invitation_token();
    let invitation_id = Uuid::now_v7();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .invitations
        .onboard_by_actor(
            actor,
            CounterOnboarding {
                invitation_id,
                tenant_id: user.tenant_id,
                place_id: req.place_id,
                email: email.clone(),
                display_name: display_name.clone(),
                locale: locale_str.clone(),
                role_id: req.role_id,
                requires_second_factor: req.requires_second_factor,
                token_hash,
                expires_at,
            },
            now,
        )
        .await?;

    let inviter_name = state
        .people
        .find_person(user.person_id)
        .await?
        .and_then(|person| person.display_name);
    send_invitation_letter(
        &state,
        site,
        InvitationLetter {
            tenant_id: user.tenant_id,
            place_id: req.place_id,
            recipient: &email,
            language: req.locale,
            raw_token: &raw_token,
            inviter_name: inviter_name.as_deref(),
            person_name: display_name.as_deref(),
            expires_at,
            now,
            route_template: ONBOARD_PATH,
        },
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(OnboardMemberResponse {
            invitation_id,
            place_id: req.place_id,
            role_id: req.role_id,
            email: email.entered().to_owned(),
            display_name,
            locale: locale_str,
            requires_second_factor: req.requires_second_factor,
            expires_at,
        }),
    ))
}

/// `POST /v1/auth/members/{membership_id}/suspend`: suspend a member, immediately closing their
/// sessions and agent delegations in this organization while preserving other organizations.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/suspend",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 204, description = "Member suspended, sessions and agent work closed"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.manage, fresh step-up, or handout rule violation", body = ErrorResponse),
        (status = 404, description = "Membership not found", body = ErrorResponse),
        (status = 409, description = "Cannot suspend the last permanent owner", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn suspend_member(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(membership_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .memberships
        .suspend_member_as(user.tenant_id, actor, membership_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/members/{membership_id}/resume`: bring a suspended member back, enforcing that
/// the actor can grant every right the member regains.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/resume",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 204, description = "Suspended member resumed"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.manage, fresh step-up, or handout rule violation", body = ErrorResponse),
        (status = 404, description = "Membership not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn resume_member(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(membership_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .memberships
        .resume_member_as(user.tenant_id, actor, membership_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/members/{membership_id}/end`: permanently end a membership, immediately closing
/// sessions, agent delegations, roles, open invitations, and personal permissions in this
/// organization.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/end",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 204, description = "Membership permanently ended"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.manage, fresh step-up, or handout rule violation", body = ErrorResponse),
        (status = 404, description = "Membership not found", body = ErrorResponse),
        (status = 409, description = "Cannot end the last permanent owner", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn end_member(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(membership_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .memberships
        .end_member_as(user.tenant_id, actor, membership_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/members/{membership_id}/sign-out`: sign a member out of this organization only.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/sign-out",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 204, description = "Member signed out of this organization"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.members.manage, fresh step-up, or owner protection", body = ErrorResponse),
        (status = 404, description = "Membership not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn sign_out_member(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(membership_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .memberships
        .sign_out_member_as(user.tenant_id, actor, membership_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/members/{membership_id}/recover-contact`: employee-assisted replacement of a
/// lost email address.
///
/// Requires fresh step-up authentication (`RequireFreshAuth`), `auth.members.recover`, and
/// `Rights::may_recover` (the employee must be able to grant every right the member holds). Works
/// only when the member takes part in this organization alone, never naming any other organization.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/recover-contact",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    request_body = RecoverMemberContactRequest,
    responses(
        (status = 200, description = "Verification code sent to the new email address", body = RecoverMemberContactResponse),
        (status = 400, description = "Invalid email or tenant header", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing step-up, auth.members.recover, may_recover refusal, or member takes part elsewhere", body = ErrorResponse),
        (status = 404, description = "Membership or contact not found", body = ErrorResponse),
        (status = 409, description = "Contact not proved or new email matches lost contact", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail or database backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn recover_member_contact(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(employee): RequireFreshAuth,
    headers: HeaderMap,
    site: CurrentSite,
    Path(membership_id): Path<Uuid>,
    Json(req): Json<RecoverMemberContactRequest>,
) -> Result<Json<RecoverMemberContactResponse>, HttpAuthError> {
    let now = state.clock.now();
    check_tenant_header(&state, &headers, &employee, RECOVER_CONTACT_PATH, now).await?;
    let site = site.known()?;
    enforce_rate_limit(
        &state,
        &format!("recover_contact:{}", employee.person_id),
        state.mfa_rate_limit,
        Some(employee.tenant_id),
        RECOVER_CONTACT_PATH,
        now,
    )
    .await?;

    let new_email = Email::parse(&req.new_email).map_err(AuthError::from)?;
    let (target, source) = authorize_member_recovery(&state, &employee, membership_id, now).await?;

    let contacts = state.contacts.contacts_of(target.member.person_id).await?;
    let lost = contacts
        .iter()
        .find(|contact| contact.id == req.lost_contact_id)
        .ok_or_else(|| AuthError::NotFound("contact not found".to_owned()))?;
    if lost.verified_at.is_none() || lost.used_for != EntranceUse::SignIn {
        return Err(AuthError::Conflict("only a proved contact can be replaced".to_owned()).into());
    }
    if lost.contact.kind() == ContactKind::Email && lost.contact.key() == new_email.key() {
        return Err(AuthError::Conflict("the new contact is the lost one".to_owned()).into());
    }

    let replacement = ContactReplacement::new(
        target.member.person_id,
        req.lost_contact_id,
        &Contact::from(new_email),
        Helper::Employee {
            tenant_id: employee.tenant_id,
            person_id: employee.person_id,
        },
    );
    let session_id = parse_session_uuid(&employee.sid);
    let started_audit = AuditEntry::new(
        employee.tenant_id,
        AuthAuditAction::ContactReplacementStarted.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: employee.person_id,
        },
        now,
    )
    .in_session(session_id)
    .at_place(employee.tenant_id)
    .on_ground(audit_code(auth::MEMBERS_RECOVER), source)
    .done_to(target.member.person_id);
    let started_audit = with_id_detail(started_audit, "membership_id", membership_id);

    let challenge_id = match start_replacement_with_audit(
        &state,
        employee.tenant_id,
        site,
        replacement,
        Some(started_audit),
    )
    .await
    {
        Ok(challenge_id) => challenge_id,
        Err(err) => {
            if err.code == AuthError::TakesPartElsewhere.code() {
                let refusal = AuditEntry::new(
                    employee.tenant_id,
                    AuthAuditAction::AccessDenied.into(),
                    AuditResult::Refused,
                    AuditActor::Person {
                        person: employee.person_id,
                    },
                    now,
                )
                .in_session(session_id)
                .without(audit_code(auth::MEMBERS_RECOVER))
                .because(audit_code(AuthError::TakesPartElsewhere.code()))
                .at_place(employee.tenant_id)
                .done_to(target.member.person_id);
                let refusal = with_id_detail(refusal, "membership_id", membership_id);
                state.audit.record_refusal(refusal);
            }
            return Err(err);
        }
    };

    Ok(Json(RecoverMemberContactResponse {
        challenge_id,
        expires_in_secs: CODE_TTL.num_seconds(),
    }))
}

/// `POST /v1/auth/members/{membership_id}/confirm-recovery`: confirm that it was the member who
/// reset their password when the organization requires confirmation.
#[utoipa::path(
    post,
    path = "/v1/auth/members/{membership_id}/confirm-recovery",
    tag = "members",
    security(("bearer_auth" = [])),
    params(("membership_id" = Uuid, Path, description = "Membership identifier")),
    responses(
        (status = 204, description = "Password recovery confirmed; member may sign in again"),
        (status = 400, description = "Invalid tenant header", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing step-up, auth.members.recover, or may_recover refusal", body = ErrorResponse),
        (status = 404, description = "Membership not found or no recovery pending", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn confirm_member_recovery(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(employee): RequireFreshAuth,
    headers: HeaderMap,
    Path(membership_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    check_tenant_header(&state, &headers, &employee, CONFIRM_RECOVERY_PATH, now).await?;
    enforce_rate_limit(
        &state,
        &format!("confirm_recovery:{}", employee.person_id),
        state.mfa_rate_limit,
        Some(employee.tenant_id),
        CONFIRM_RECOVERY_PATH,
        now,
    )
    .await?;
    let actor = Actor {
        person_id: employee.person_id,
        confirmation: Confirmation::Fresh,
        session: parse_session_uuid(&employee.sid),
    };
    state
        .recovery
        .confirm_recovery_by_actor(employee.tenant_id, actor, membership_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Verify `auth.members.recover` and `Rights::may_recover` for `employee` helping `membership_id`.
async fn authorize_member_recovery(
    state: &AuthRouterState,
    employee: &InteractiveUser,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(MemberSummary, Source), HttpAuthError> {
    let caller = AuthPrincipal::from_interactive(employee.clone());
    require_access(state, &caller, auth::MEMBERS_RECOVER, employee.tenant_id).await?;

    let target = state
        .memberships
        .find_member_by_id(employee.tenant_id, membership_id, now)
        .await?
        .ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;
    if target.member.status == MembershipStatus::Ended {
        return Err(AuthError::NotFound("membership not found".to_owned()).into());
    }

    let actor_held = state
        .roles
        .rights_of(
            employee.tenant_id,
            employee.person_id,
            vec![employee.tenant_id],
            now,
        )
        .await?;
    let catalog = state.roles.catalog();
    let source = actor_held
        .check(
            &catalog,
            Question {
                permission: auth::MEMBERS_RECOVER,
                place: employee.tenant_id,
                confirmation: Confirmation::Fresh,
            },
        )
        .granted()?;
    let target_held = state
        .roles
        .rights_of(
            employee.tenant_id,
            target.member.person_id,
            vec![employee.tenant_id],
            now,
        )
        .await?;
    if let Err(refusal) = actor_held.rights(&catalog).may_recover(&target_held.rows) {
        let entry = AuditEntry::new(
            employee.tenant_id,
            AuthAuditAction::RightsChangeRefused.into(),
            AuditResult::Refused,
            AuditActor::Person {
                person: employee.person_id,
            },
            now,
        )
        .in_session(parse_session_uuid(&employee.sid))
        .on_ground(audit_code(auth::MEMBERS_RECOVER), source)
        .because(audit_code(refusal.code()))
        .at_place(employee.tenant_id)
        .done_to(target.member.person_id);
        let entry = with_id_detail(entry, "membership_id", membership_id);
        state.audit.record_refusal(entry);
        return Err(AuthError::Refused(refusal).into());
    }
    Ok((target, source))
}

async fn check_tenant_header(
    state: &AuthRouterState,
    headers: &HeaderMap,
    user: &InteractiveUser,
    route_template: &'static str,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    let mut tenant_headers = headers.get_all(TENANT_HEADER).iter();
    let Some(raw_hdr) = tenant_headers.next() else {
        return Ok(());
    };
    if tenant_headers.next().is_some() {
        return Err(HttpAuthError::bad_request(
            "invalid_tenant_header",
            "duplicate X-Tenant-Id header rejected",
        ));
    }
    let hdr_str = raw_hdr.to_str().map_err(|_| {
        HttpAuthError::bad_request("invalid_tenant_header", "invalid X-Tenant-Id header")
    })?;
    if hdr_str.len() > 64 || has_control_byte(hdr_str.as_bytes()) {
        return Err(HttpAuthError::bad_request(
            "invalid_tenant_header",
            "invalid X-Tenant-Id header",
        ));
    }
    let requested = Uuid::parse_str(hdr_str.trim()).map_err(|_| {
        HttpAuthError::bad_request("invalid_tenant_header", "X-Tenant-Id must be a UUID")
    })?;
    if requested != user.tenant_id {
        let ev = AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::AccessDenied,
            AuditOutcome::SecurityAlert,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone())
        .with_error_code("tenant_isolation_violation");
        record_audit_and_telemetry(state, ev, route_template, "4xx").await;
        return Err(AuthError::TenantIsolationViolation.into());
    }
    Ok(())
}

fn parse_status_filter(raw: Option<&str>) -> Result<Option<MembershipStatus>, HttpAuthError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("active") => Ok(Some(MembershipStatus::Active)),
        Some("suspended") => Ok(Some(MembershipStatus::Suspended)),
        Some("ended") => Ok(Some(MembershipStatus::Ended)),
        Some(_) => Err(HttpAuthError::bad_request(
            "invalid_request",
            "status must be one of `active`, `suspended`, or `ended`",
        )),
    }
}

fn member_card_response(
    summary: MemberSummary,
    contacts: Option<Vec<ContactResponse>>,
) -> MemberCardResponse {
    MemberCardResponse {
        membership_id: summary.member.membership_id,
        person_id: summary.member.person_id,
        tenant_id: summary.member.tenant_id,
        status: summary.member.status,
        person_status: summary.member.person_status,
        display_name: summary.member.display_name,
        locale: summary.member.locale,
        requires_second_factor: summary.member.requires_second_factor,
        recovery_pending_since: summary.member.recovery_pending_since,
        assignments: summary
            .assignments
            .into_iter()
            .map(|a| MemberRoleResponse {
                assignment_id: a.assignment_id,
                role_id: a.role_id,
                role_name: a.role_name,
                is_owner: a.is_owner,
                place_id: a.place_id,
                expires_at: a.expires_at,
            })
            .collect(),
        contacts,
    }
}

fn contact_response(stored: &StoredContact, in_full: bool) -> ContactResponse {
    ContactResponse {
        id: stored.id,
        kind: stored.contact.kind(),
        value: if in_full {
            stored.contact.entered().to_owned()
        } else {
            stored.contact.masked()
        },
        in_full,
        proved: stored.verified_at.is_some(),
        primary: stored.is_primary,
        leaves_at: stored.leaves_at,
    }
}

fn audit_code(code: &str) -> AuditCode {
    AuditCode::try_from(code).unwrap_or_else(|_| AuditCode::unreadable())
}

fn with_id_detail(entry: AuditEntry, name: &str, id: Uuid) -> AuditEntry {
    entry
        .clone()
        .with_detail(audit_code(name), Detail::Id(id))
        .unwrap_or(entry)
}
