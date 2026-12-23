//! Invitations to a place of an organization and server-side unfinished registration.
//!
//! Creating, renewing, and revoking invitations enforce place-scoped permissions and the
//! handing-out rule atomically under the organization queue lock. Accepting an invitation admits
//! the new password through `PasswordGate::admit`, proves the invited address without overwriting
//! any existing account, and admits the person without a role if the author lost rights before
//! acceptance.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditActor, AuditEntry};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::dpop::ConfirmationClaim;
use oxi_auth_core::dto::{
    AcceptInvitationRequest, AcceptInvitationResponse, CreateInvitationRequest, ErrorResponse,
    InspectInvitationRequest, InvitationInspectResponse, InvitationListResponse,
    InvitationResponse, MfaRequiredResponse, RenewInvitationRequest, SaveRegistrationRequest,
};
use oxi_auth_core::invitation::{
    CounterDraft, NewInvitation, OpenInvitation, RegistrationDraft, hash_invitation_token,
    new_invitation_token,
};
use oxi_auth_core::mail::{Language, Mail, MailData, MailKind, MailRecipient, MailSender};
use oxi_auth_core::one_time;
use oxi_auth_core::password::{MAX_PASSWORD_BYTES, PasswordEnrollmentContext};
use oxi_auth_core::people::{EntranceUse, NewName, NewPerson};
use oxi_auth_core::ports::{
    Actor, AsyncPasswordHasher, AuditStore, ContactStore, InvitationRenewal, InvitationStore,
    MembershipStore, PeopleStore, PlaceStore, RoleStore, SavedRegistration, StoredPlace,
};
use oxi_auth_core::rights::{Access, Confirmation, MembershipStatus, PlaceTree, Question, auth};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::text::{MAX_DISPLAY_NAME_CHARS, check_single_line};
use oxi_auth_verify_core::PrincipalKind as TokenKind;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{
    AuthPrincipal, ClientDevice, OptionalPeerAddr, RequireTenant, confirmation_of,
    extract_access_token, resolve_client_ip,
};
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::codes::mail_place;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance, verify_dpop_for_resource};
use crate::rooms::shared::issue::{
    SignIn, create_interactive_session_artifacts, second_step_response,
};
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;
use crate::verifier::refused;

const INVITATIONS_PATH: &str = "/v1/auth/invitations";
const INVITATION_PATH: &str = "/v1/auth/invitations/{invitation_id}";
const RENEW_PATH: &str = "/v1/auth/invitations/{invitation_id}/renew";
const INSPECT_PATH: &str = "/v1/auth/invitations/inspect";
const REGISTRATION_PATH: &str = "/v1/auth/invitations/registration";
const ACCEPT_PATH: &str = "/v1/auth/invitations/accept";

const DEFAULT_EXPIRY_SECS: i64 = 7 * 24 * 60 * 60;
const MIN_EXPIRY_SECS: i64 = 60;
const MAX_EXPIRY_SECS: i64 = 90 * 24 * 60 * 60;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(
            INVITATIONS_PATH,
            get(list_invitations).post(create_invitation),
        )
        .route(INVITATION_PATH, delete(revoke_invitation))
        .route(RENEW_PATH, post(renew_invitation))
        .route(INSPECT_PATH, post(inspect_invitation))
        .route(REGISTRATION_PATH, post(save_registration))
        .route(ACCEPT_PATH, post(accept_invitation))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ListQuery {
    #[serde(default)]
    place_id: Option<Uuid>,
}

/// `POST /v1/auth/invitations`: invite a person to a place with a role and deadline.
#[utoipa::path(
    post,
    path = "/v1/auth/invitations",
    tag = "invitations",
    security(("bearer_auth" = [])),
    request_body = CreateInvitationRequest,
    responses(
        (status = 201, description = "Invitation created and email sent", body = InvitationResponse),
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
pub(crate) async fn create_invitation(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    site: CurrentSite,
    Json(req): Json<CreateInvitationRequest>,
) -> Result<(StatusCode, Json<InvitationResponse>), HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let site = site.known()?;
    let now = state.clock.now();
    require_mail_configured(&state)?;
    enforce_rate_limit(
        &state,
        &format!("invitations:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        INVITATIONS_PATH,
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

    // Refuse inviting someone who is already an active or suspended member here.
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
    let invitation = NewInvitation {
        id: invitation_id,
        tenant_id: user.tenant_id,
        place_id: req.place_id,
        email: email.clone(),
        locale: locale_str.clone(),
        role_id: req.role_id,
        requires_second_factor: req.requires_second_factor,
        token_hash,
        invited_by: user.membership_id,
        expires_at,
    };
    state
        .invitations
        .invite_by_actor(actor, invitation, now)
        .await?;

    if display_name.is_some() || req.requires_second_factor {
        let draft = RegistrationDraft {
            invitation_id: invitation_id.to_string(),
            tenant_id: user.tenant_id,
            display_name: display_name.clone(),
            locale: locale_str.clone(),
            requires_second_factor: req.requires_second_factor,
            created_at_counter: false,
            updated_at: now,
            expires_at,
        };
        one_time::upsert(&*state.one_time, draft, now).await?;
    }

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
            route_template: INVITATIONS_PATH,
        },
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(InvitationResponse {
            id: invitation_id,
            place_id: req.place_id,
            email: email.entered().to_owned(),
            locale: locale_str,
            role_id: Some(req.role_id),
            invited_by: user.membership_id,
            created_at: now,
            expires_at,
        }),
    ))
}

/// `GET /v1/auth/invitations`: list open invitations of the organization, scoped to places where
/// the caller has `auth.members.view` or `auth.members.invite`.
#[utoipa::path(
    get,
    path = "/v1/auth/invitations",
    tag = "invitations",
    security(("bearer_auth" = [])),
    params(ListQuery),
    responses(
        (status = 200, description = "Open invitations visible to the caller", body = InvitationListResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission to view invitations", body = ErrorResponse),
        (status = 404, description = "Place not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_invitations(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Query(query): Query<ListQuery>,
) -> Result<Json<InvitationListResponse>, HttpAuthError> {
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
    let rights = held.rights(&catalog);

    let mut visible: BTreeSet<Uuid> = rights
        .places_with(&tree, auth::MEMBERS_VIEW)
        .into_iter()
        .collect();
    visible.extend(rights.places_with(&tree, auth::MEMBERS_INVITE));

    let filter_places: BTreeSet<Uuid> = if let Some(place_id) = query.place_id {
        if !visible.contains(&place_id) {
            // Produce the canonical denial (404 for unknown/foreign place, 403 for missing right).
            require_access(&state, &tenant.principal, auth::MEMBERS_VIEW, place_id).await?;
        }
        subtree_of(&places, place_id)
            .into_iter()
            .filter(|id| visible.contains(id))
            .collect()
    } else {
        if visible.is_empty() {
            require_access(
                &state,
                &tenant.principal,
                auth::MEMBERS_VIEW,
                user.tenant_id,
            )
            .await?;
        }
        visible
    };

    let open = state
        .invitations
        .open_invitations(user.tenant_id, now)
        .await?;
    let counters = state
        .invitations
        .open_counter_drafts(user.tenant_id, now)
        .await?;
    let mut invitations: Vec<InvitationResponse> = open
        .into_iter()
        .filter(|inv| filter_places.contains(&inv.place_id))
        .map(invitation_response)
        .chain(
            counters
                .into_iter()
                .filter(|draft| filter_places.contains(&draft.place_id))
                .map(counter_draft_response),
        )
        .collect();
    invitations.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(Json(InvitationListResponse { invitations }))
}

/// `POST /v1/auth/invitations/{invitation_id}/renew`: issue a new token, extend the deadline, and
/// resend the invitation letter.
#[utoipa::path(
    post,
    path = "/v1/auth/invitations/{invitation_id}/renew",
    tag = "invitations",
    security(("bearer_auth" = [])),
    params(("invitation_id" = Uuid, Path, description = "Invitation identifier")),
    request_body = RenewInvitationRequest,
    responses(
        (status = 200, description = "Invitation renewed and email resent", body = InvitationResponse),
        (status = 400, description = "Invalid expiry", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission or handout rule violation", body = ErrorResponse),
        (status = 404, description = "No open invitation with this id", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail or database backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn renew_invitation(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    site: CurrentSite,
    Path(invitation_id): Path<Uuid>,
    Json(req): Json<RenewInvitationRequest>,
) -> Result<Json<InvitationResponse>, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let site = site.known()?;
    let now = state.clock.now();
    require_mail_configured(&state)?;
    enforce_rate_limit(
        &state,
        &format!("invitations_renew:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        RENEW_PATH,
        now,
    )
    .await?;
    let expires_at = resolve_expiry(now, req.expires_in_secs, req.expires_at)?;
    let (raw_token, token_hash) = new_invitation_token();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    let renewed = state
        .invitations
        .renew_invitation_by_actor(
            user.tenant_id,
            actor,
            InvitationRenewal {
                invitation_id,
                token_hash,
                expires_at,
            },
            now,
        )
        .await?;

    // Keep any unfinished registration draft alive until the new deadline without ever lowering
    // `requires_second_factor` below the invitation row.
    let mut person_name = None;
    if let Some(mut draft) =
        one_time::read::<_, RegistrationDraft>(&*state.one_time, &invitation_id.to_string(), now)
            .await?
    {
        person_name.clone_from(&draft.display_name);
        draft.requires_second_factor = renewed.requires_second_factor;
        draft.expires_at = expires_at;
        draft.updated_at = now;
        one_time::upsert(&*state.one_time, draft, now).await?;
    }

    let recipient =
        Email::parse(&renewed.email).map_err(|e| AuthError::Serialization(e.to_string()))?;
    let language = renewed
        .locale
        .as_deref()
        .and_then(|tag| tag.parse::<Language>().ok());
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
            place_id: renewed.place_id,
            recipient: &recipient,
            language,
            raw_token: &raw_token,
            inviter_name: inviter_name.as_deref(),
            person_name: person_name.as_deref(),
            expires_at,
            now,
            route_template: RENEW_PATH,
        },
    )
    .await?;

    Ok(Json(invitation_response(renewed)))
}

/// `DELETE /v1/auth/invitations/{invitation_id}`: revoke an open invitation (or roleless counter
/// onboarding draft) and wipe any unfinished registration draft tied to it.
#[utoipa::path(
    delete,
    path = "/v1/auth/invitations/{invitation_id}",
    tag = "invitations",
    security(("bearer_auth" = [])),
    params(("invitation_id" = Uuid, Path, description = "Invitation identifier")),
    responses(
        (status = 204, description = "Invitation revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing permission to revoke invitation", body = ErrorResponse),
        (status = 404, description = "No open invitation with this id", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_invitation(
    State(state): State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    Path(invitation_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let user = tenant.principal.interactive()?.clone();
    let now = state.clock.now();
    let actor = Actor {
        person_id: user.person_id,
        confirmation: confirmation_of(&state, &user).await?,
        session: parse_session_uuid(&user.sid),
    };
    state
        .invitations
        .revoke_invitation_by_actor(user.tenant_id, actor, invitation_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/invitations/inspect`: read an open invitation and any saved unfinished
/// registration progress without consuming the invitation.
#[utoipa::path(
    post,
    path = "/v1/auth/invitations/inspect",
    tag = "invitations",
    request_body = InspectInvitationRequest,
    responses(
        (status = 200, description = "Open invitation and saved registration state", body = InvitationInspectResponse),
        (status = 403, description = "Invalid, used, revoked, or expired invitation token", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn inspect_invitation(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<InspectInvitationRequest>,
) -> Result<Json<InvitationInspectResponse>, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    site.place_for(req.tenant_id)?;

    let check = NetworkCheck {
        area: "invitation_inspect",
        client_ip: &client_ip,
        tenant_id: Some(req.tenant_id),
        route_template: INSPECT_PATH,
        now,
    };
    let work = async {
        let token_hash = hash_invitation_token(&req.token);
        let pending = load_pending_invitation(&state, req.tenant_id, &token_hash, now).await?;
        let response = build_inspect_response(&state, &pending).await?;
        Ok(Json(response))
    };
    judged_by_failures(&state, check, work).await
}

/// `POST /v1/auth/invitations/registration`: save unfinished registration fields on the server
/// (PostgreSQL `one_time_values`) so the flow survives closing the app or restarting the server.
#[utoipa::path(
    post,
    path = "/v1/auth/invitations/registration",
    tag = "invitations",
    request_body = SaveRegistrationRequest,
    responses(
        (status = 200, description = "Registration draft saved", body = InvitationInspectResponse),
        (status = 400, description = "Invalid display name or locale", body = ErrorResponse),
        (status = 403, description = "Invalid, used, revoked, or expired invitation token", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn save_registration(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<SaveRegistrationRequest>,
) -> Result<Json<InvitationInspectResponse>, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    site.place_for(req.tenant_id)?;

    let display_name = validate_display_name(req.display_name)?;
    let locale = req.locale.map(|lang| lang.as_str().to_owned());

    let check = NetworkCheck {
        area: "invitation_registration",
        client_ip: &client_ip,
        tenant_id: Some(req.tenant_id),
        route_template: REGISTRATION_PATH,
        now,
    };
    let work = async {
        let token_hash = hash_invitation_token(&req.token);
        let saved = state
            .invitations
            .save_registration_draft(req.tenant_id, &token_hash, display_name, locale, now)
            .await?;
        let pending = match saved {
            SavedRegistration::WithRole { invitation, draft } => PendingInvitation::WithRole {
                invitation,
                draft: Some(draft),
            },
            SavedRegistration::Counter(counter) => PendingInvitation::Counter(counter),
        };
        let response = build_inspect_response(&state, &pending).await?;
        Ok(Json(response))
    };
    judged_by_failures(&state, check, work).await
}

/// `POST /v1/auth/invitations/accept`: complete registration and accept the invitation.
///
/// New passwords pass through `PasswordGate::admit` (breached list, weak list, length, and
/// contextual terms) before the invitation is consumed: a refused password or an unavailable
/// breach list leaves the invitation and any saved draft intact.
#[utoipa::path(
    post,
    path = "/v1/auth/invitations/accept",
    tag = "invitations",
    params(("DPoP" = Option<String>, Header, description = "RFC 9449 proof for the invitation request")),
    request_body = AcceptInvitationRequest,
    responses(
        (status = 200, description = "Invitation accepted and interactive session issued", body = AcceptInvitationResponse),
        (status = 202, description = "Second factor challenge or mandatory enrollment required", body = MfaRequiredResponse),
        (status = 400, description = "Password rejected by PasswordGate or invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid bearer token or session when joining as existing account", body = ErrorResponse),
        (status = 403, description = "Invalid, used, revoked, or expired invitation token", body = ErrorResponse),
        (status = 409, description = "Verified account already exists or invitation predates membership end", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Caller session is locked", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Breach file unavailable or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn accept_invitation(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    parts: Parts,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<AcceptInvitationRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let headers = &parts.headers;
    let site = site.known()?;
    let client = admit_client(req.client, headers)?;
    let client_ip = resolve_client_ip(peer, headers, &state.trusted_proxies);
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    site.place_for(req.tenant_id)?;

    let req_name = validate_display_name(req.display_name)?;
    let req_locale = req.locale.map(|lang| lang.as_str().to_owned());
    let sender_binding_hash =
        verify_request_sender_proof(&state, headers, "POST", ACCEPT_PATH, now).await?;
    let client_id =
        super::sign_in::checked_client_id(req.client_id, state.effective_max_client_id_bytes())?;
    let (caller_person, dpop_cnf) =
        optional_authenticated_person(&state, &parts, site, now).await?;

    let check = NetworkCheck {
        area: "invitation_accept",
        client_ip: &client_ip,
        tenant_id: Some(req.tenant_id),
        route_template: ACCEPT_PATH,
        now,
    };
    let work = async {
        let token_hash = hash_invitation_token(&req.token);
        let pending = load_pending_invitation(&state, req.tenant_id, &token_hash, now).await?;
        let invited_email = pending.email()?;
        let requires_second_factor = pending.requires_second_factor();
        let display_name = req_name.or_else(|| pending.display_name().map(str::to_owned));
        let locale = req_locale.or_else(|| pending.locale().map(str::to_owned));

        let existing = state
            .contacts
            .find_by_contact(&Contact::from(invited_email.clone()))
            .await?;

        let (member, role_granted, methods) = if let Some(owner) = existing {
            let Some((caller_id, caller_methods)) = caller_person.as_ref() else {
                return Err(AuthError::ExistingAccount.into());
            };
            if owner.used_for != EntranceUse::SignIn || *caller_id != owner.person_id {
                return Err(AuthError::ExistingAccount.into());
            }
            match pending {
                PendingInvitation::WithRole { .. } => {
                    let accepted = state
                        .invitations
                        .accept_invitation_for_member(
                            req.tenant_id,
                            &token_hash,
                            owner.person_id,
                            now,
                        )
                        .await?;
                    if !accepted.role_granted {
                        log_role_refused();
                    }
                    (
                        accepted.member,
                        accepted.role_granted,
                        caller_methods.clone(),
                    )
                }
                PendingInvitation::Counter(_) => {
                    let member = state
                        .invitations
                        .accept_counter_draft_for_member(
                            req.tenant_id,
                            &token_hash,
                            owner.person_id,
                            now,
                        )
                        .await?;
                    (member, false, caller_methods.clone())
                }
            }
        } else {
            let raw_password = req.password.ok_or_else(|| {
                HttpAuthError::bad_request(
                    "invalid_request",
                    "password is required to register a new account",
                )
            })?;
            if raw_password.len() > MAX_PASSWORD_BYTES {
                return Err(AuthError::InvalidPasswordInput(format!(
                    "password length exceeds {MAX_PASSWORD_BYTES} bytes"
                ))
                .into());
            }
            let password = SecretString::new(raw_password);
            let mut contextual_terms: Vec<&str> =
                vec![invited_email.entered(), &state.service_name];
            if let Some(name) = display_name.as_deref() {
                contextual_terms.push(name);
            }
            let ctx = PasswordEnrollmentContext {
                mfa_enforced: requires_second_factor,
                contextual_terms,
            };
            let admitted = state.password_gate.admit(&password, &ctx).await?;
            let hash = state.password_hasher.hash_new_password(admitted).await?;
            let person = NewPerson {
                display_name: display_name.map(|text| NewName {
                    text,
                    confirmed: true,
                }),
                locale,
                contacts: Vec::new(),
                password_hash: Some(SecretString::new(hash)),
            };
            match pending {
                PendingInvitation::WithRole { .. } => {
                    let accepted = state
                        .invitations
                        .register_with_invitation(req.tenant_id, &token_hash, person, now)
                        .await?;
                    if !accepted.role_granted {
                        log_role_refused();
                    }
                    (
                        accepted.member,
                        accepted.role_granted,
                        vec!["pwd".to_owned()],
                    )
                }
                PendingInvitation::Counter(_) => {
                    let member = state
                        .invitations
                        .register_with_counter_draft(req.tenant_id, &token_hash, person, now)
                        .await?;
                    (member, false, vec!["pwd".to_owned()])
                }
            }
        };

        let sign_in = SignIn {
            member: &member,
            site,
            device: &device,
            client,
            client_id: &client_id,
            methods,
            sender_binding_hash,
            dpop_cnf,
            issue_id_token: req.issue_id_token,
            nonce: req.nonce,
            now,
            route_template: ACCEPT_PATH,
            password_change_advised: false,
        };
        if let Some(step) = second_step_response(&state, &sign_in).await? {
            return Ok(step);
        }
        let (session, resp_headers) = create_interactive_session_artifacts(&state, sign_in).await?;
        Ok((
            StatusCode::OK,
            resp_headers,
            Json(AcceptInvitationResponse {
                session,
                role_granted,
            }),
        )
            .into_response())
    };
    judged_by_failures(&state, check, work).await
}

fn log_role_refused() {
    tracing::info!(
        name: "invitation_role_refused",
        target: "oxi_auth.security",
        route_template = ACCEPT_PATH,
        "an invitation was accepted without its role because its author no longer had the right"
    );
}

enum PendingInvitation {
    WithRole {
        invitation: oxi_auth_core::invitation::CheckedInvitation,
        draft: Option<RegistrationDraft>,
    },
    Counter(CounterDraft),
}

impl PendingInvitation {
    fn email(&self) -> Result<Email, HttpAuthError> {
        match self {
            Self::WithRole { invitation, .. } => Ok(invitation.email.clone()),
            Self::Counter(draft) => Email::parse(&draft.email)
                .map_err(|e| AuthError::Serialization(e.to_string()).into()),
        }
    }

    fn place_id(&self) -> Uuid {
        match self {
            Self::WithRole { invitation, .. } => invitation.place_id,
            Self::Counter(draft) => draft.place_id,
        }
    }

    fn role_id(&self) -> Option<Uuid> {
        match self {
            Self::WithRole { invitation, .. } => Some(invitation.role_id),
            Self::Counter(_) => None,
        }
    }

    fn display_name(&self) -> Option<&str> {
        match self {
            Self::WithRole { draft, .. } => draft.as_ref().and_then(|d| d.display_name.as_deref()),
            Self::Counter(draft) => draft.display_name.as_deref(),
        }
    }

    fn locale(&self) -> Option<&str> {
        match self {
            Self::WithRole { invitation, draft } => draft
                .as_ref()
                .and_then(|d| d.locale.as_deref())
                .or(invitation.locale.as_deref()),
            Self::Counter(draft) => draft.locale.as_deref(),
        }
    }

    fn requires_second_factor(&self) -> bool {
        match self {
            Self::WithRole { invitation, .. } => invitation.requires_second_factor,
            Self::Counter(draft) => draft.requires_second_factor,
        }
    }

    fn expires_at(&self) -> DateTime<Utc> {
        match self {
            Self::WithRole { invitation, .. } => invitation.expires_at,
            Self::Counter(draft) => draft.expires_at,
        }
    }
}

async fn load_pending_invitation(
    state: &AuthRouterState,
    tenant_id: Uuid,
    token_hash: &str,
    now: DateTime<Utc>,
) -> Result<PendingInvitation, HttpAuthError> {
    match state
        .invitations
        .inspect_invitation(tenant_id, token_hash, now)
        .await
    {
        Ok(invitation) => {
            let draft = one_time::read::<_, RegistrationDraft>(
                &*state.one_time,
                &invitation.id.to_string(),
                now,
            )
            .await?;
            Ok(PendingInvitation::WithRole { invitation, draft })
        }
        Err(AuthError::AccessDenied(_)) => {
            let counter = one_time::read::<_, CounterDraft>(&*state.one_time, token_hash, now)
                .await?
                .filter(|draft| draft.tenant_id == tenant_id)
                .ok_or_else(|| {
                    AuthError::AccessDenied("invalid or expired invitation".to_owned())
                })?;
            Ok(PendingInvitation::Counter(counter))
        }
        Err(err) => Err(err.into()),
    }
}

async fn build_inspect_response(
    state: &AuthRouterState,
    pending: &PendingInvitation,
) -> Result<InvitationInspectResponse, HttpAuthError> {
    let email = pending.email()?;
    let existing_account = state
        .contacts
        .find_by_contact(&Contact::from(email.clone()))
        .await?
        .is_some();
    Ok(InvitationInspectResponse {
        place_id: pending.place_id(),
        role_id: pending.role_id(),
        email: email.entered().to_owned(),
        locale: pending.locale().map(str::to_owned),
        display_name: pending.display_name().map(str::to_owned),
        requires_second_factor: pending.requires_second_factor(),
        expires_at: pending.expires_at(),
        existing_account,
    })
}

// The invitation selects the destination site. An existing caller authenticates in
// their original organization and proves possession of their key exactly once.
async fn optional_authenticated_person(
    state: &AuthRouterState,
    parts: &Parts,
    site: &Site,
    now: DateTime<Utc>,
) -> Result<(Option<(Uuid, Vec<String>)>, Option<ConfirmationClaim>), HttpAuthError> {
    let Some((token, scheme_is_dpop)) = extract_access_token(&parts.headers, state.dpop_mode)?
    else {
        let htu = request_htu(site, Some(&parts.uri), ACCEPT_PATH);
        let cnf = verify_dpop_for_issuance(state, &parts.headers, "POST", &htu, now).await?;
        return Ok((None, cnf));
    };
    let (claims, cnf) = state
        .jwt
        .verify_access_token_with_cnf(token, now)
        .map_err(refused)?;
    if claims.principal_kind != TokenKind::Interactive {
        return Err(AuthError::InteractivePrincipalRequired.into());
    }
    verify_dpop_for_resource(state, parts, token, scheme_is_dpop, cnf.as_ref(), now).await?;
    let caller = AuthPrincipal::finish_verified_claims(claims, state, now).await?;
    let user = caller.interactive()?;
    if user.locked {
        return Err(AuthError::SessionLocked.into());
    }
    Ok((Some((user.person_id, user.amr.clone())), cnf))
}

fn invitation_response(open: OpenInvitation) -> InvitationResponse {
    InvitationResponse {
        id: open.id,
        place_id: open.place_id,
        email: open.email,
        locale: open.locale,
        role_id: Some(open.role_id),
        invited_by: open.invited_by,
        created_at: open.created_at,
        expires_at: open.expires_at,
    }
}

fn counter_draft_response(draft: CounterDraft) -> InvitationResponse {
    InvitationResponse {
        id: draft.id,
        place_id: draft.place_id,
        email: draft.email,
        locale: draft.locale,
        role_id: None,
        invited_by: draft.invited_by,
        created_at: draft.created_at,
        expires_at: draft.expires_at,
    }
}

pub(super) fn require_mail_configured(state: &AuthRouterState) -> Result<(), HttpAuthError> {
    if state.mail_sender.is_none() {
        return Err(AuthError::StoreUnavailable("mail sender is not configured".to_owned()).into());
    }
    Ok(())
}

pub(super) fn resolve_expiry(
    now: DateTime<Utc>,
    expires_in_secs: Option<u64>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<DateTime<Utc>, HttpAuthError> {
    match (expires_in_secs, expires_at) {
        (Some(_), Some(_)) => Err(HttpAuthError::bad_request(
            "invalid_request",
            "give either `expires_in_secs` or `expires_at`, not both",
        )),
        (Some(secs), None) => {
            let secs = i64::try_from(secs).unwrap_or(i64::MAX);
            if !(MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&secs) {
                return Err(HttpAuthError::bad_request(
                    "invalid_request",
                    format!(
                        "`expires_in_secs` must be between {MIN_EXPIRY_SECS} and {MAX_EXPIRY_SECS}"
                    ),
                ));
            }
            now.checked_add_signed(Duration::seconds(secs))
                .ok_or_else(|| {
                    HttpAuthError::bad_request("invalid_request", "expiry timestamp overflow")
                })
        }
        (None, Some(at)) => {
            let delta = (at - now).num_seconds();
            if !(MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&delta) {
                return Err(HttpAuthError::bad_request(
                    "invalid_request",
                    format!(
                        "`expires_at` must be between {MIN_EXPIRY_SECS} and {MAX_EXPIRY_SECS} seconds in the future"
                    ),
                ));
            }
            Ok(at)
        }
        (None, None) => now
            .checked_add_signed(Duration::seconds(DEFAULT_EXPIRY_SECS))
            .ok_or_else(|| {
                HttpAuthError::bad_request("invalid_request", "expiry timestamp overflow")
            }),
    }
}

pub(super) fn validate_display_name(raw: Option<String>) -> Result<Option<String>, HttpAuthError> {
    match raw {
        None => Ok(None),
        Some(text) => check_single_line(&text, "display_name", MAX_DISPLAY_NAME_CHARS)
            .map(|trimmed| Some(trimmed.to_owned()))
            .map_err(|_| HttpAuthError::bad_request("invalid_request", "invalid request")),
    }
}

pub(super) struct InvitationLetter<'a> {
    pub(super) tenant_id: Uuid,
    pub(super) place_id: Uuid,
    pub(super) recipient: &'a Email,
    pub(super) language: Option<Language>,
    pub(super) raw_token: &'a SecretString,
    pub(super) inviter_name: Option<&'a str>,
    pub(super) person_name: Option<&'a str>,
    pub(super) expires_at: DateTime<Utc>,
    pub(super) now: DateTime<Utc>,
    pub(super) route_template: &'static str,
}

pub(super) async fn send_invitation_letter(
    state: &AuthRouterState,
    site: &Site,
    letter: InvitationLetter<'_>,
) -> Result<(), HttpAuthError> {
    let sender = state
        .mail_sender
        .as_ref()
        .ok_or_else(|| AuthError::StoreUnavailable("mail sender is not configured".to_owned()))?;
    let place = mail_place(state, letter.tenant_id, letter.place_id).await?;
    let link = format!(
        "{}/invitations/accept#token={}",
        site.origin().trim_end_matches('/'),
        letter.raw_token.expose_secret()
    );
    let secs = u64::try_from((letter.expires_at - letter.now).num_seconds().max(1)).unwrap_or(1);
    let days = i64::try_from(secs.div_ceil(86_400)).unwrap_or(1);
    let mut data = MailData::new().text("link", link).number("days", days);
    if let Some(inviter) = letter.inviter_name {
        data = data.text("inviter_name", inviter);
    }
    if let Some(person) = letter.person_name {
        data = data.text("person_name", person);
    }
    let mail = Mail {
        id: Uuid::now_v7(),
        place,
        language: letter.language,
        kind: MailKind::INVITATION,
        recipient: MailRecipient::from_verified(letter.recipient.key()),
        data,
    };
    if let Err(err) = sender.send(&mail).await {
        tracing::warn!(
            name: "invitation_mail_failed",
            target: "oxi_auth.mail",
            route_template = letter.route_template,
            error_category = "upstream",
            "an invitation letter could not be delivered"
        );
        return Err(AuthError::from(err).into());
    }
    Ok(())
}

pub(super) fn parse_session_uuid(sid: &str) -> Option<Uuid> {
    let number = sid.rsplit('_').next().unwrap_or(sid);
    Uuid::parse_str(number).ok()
}

pub(super) fn build_place_tree(places: &[StoredPlace]) -> Result<PlaceTree, HttpAuthError> {
    PlaceTree::new(places.iter().map(|place| place.row.clone()).collect())
        .map_err(|err| AuthError::Serialization(err.to_string()).into())
}

pub(super) fn subtree_of(places: &[StoredPlace], ancestor: Uuid) -> Vec<Uuid> {
    places
        .iter()
        .filter(|place| place.row.path.ids().contains(&ancestor))
        .map(|place| place.row.path.place())
        .collect()
}

pub(super) async fn record_permission_refusal(
    state: &AuthRouterState,
    tenant_id: Uuid,
    actor_person_id: Uuid,
    session_id: Option<Uuid>,
    permission: &str,
    place_id: Uuid,
    now: DateTime<Utc>,
) {
    let held = state
        .roles
        .rights_of(tenant_id, actor_person_id, vec![place_id], now)
        .await;
    let catalog = state.roles.catalog();
    if let Ok(held) = held
        && let Access::Denied(denial) = held.check(
            &catalog,
            Question {
                permission,
                place: place_id,
                confirmation: Confirmation::Absent,
            },
        )
    {
        let entry = AuditEntry::right_refused(
            tenant_id,
            AuditActor::Person {
                person: actor_person_id,
            },
            permission,
            place_id,
            &denial,
            now,
        )
        .in_session(session_id);
        state.audit.record_refusal(entry);
    }
}
