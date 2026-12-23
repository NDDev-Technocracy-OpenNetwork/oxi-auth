//! Personal data erasure, cancellation within the return window, and self-service data export.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::consent::{DocumentKey, Proof, Speaker};
use oxi_auth_core::contact::Contact;
use oxi_auth_core::dto::{
    AcceptedText, CancelErasureRequest, ErasureStatusResponse, ErrorResponse, ExportedConsent,
    ExportedContact, ExportedExternalIdentity, ExportedMembership, ExportedPasskey,
    ExportedProfile, ExportedSession, MAX_EXPORT_ITEMS, PersonalDataExportResponse,
    RequestErasureRequest,
};
use oxi_auth_core::erasure::{By, Grace};
use oxi_auth_core::guessing::{GuessMethod, GuessSubject, reopen_unknown_devices};
use oxi_auth_core::password::{MAX_PASSWORD_BYTES, PasswordCheck};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::{
    AsyncPasswordHasher, ConsentStore, ContactStore, CredentialStore, ErasureAsk, ErasureStore,
    FactorStore, MembershipStore, PeopleStore, SessionStore,
};
use oxi_auth_core::rights::{MembershipStatus, PersonStatus};
use oxi_auth_core::secret::{SecretString, domain_hash_hex};
use oxi_auth_core::sign_in::Proof as SignInProof;
use oxi_auth_core::totp::{RecoveryCodeSet, TotpSecret};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, OptionalFreshAuth, OptionalPeerAddr, RequireFreshAuth, resolve_client_ip,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::limits::{GuessRequest, require_known_tenant};
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

/// Default grace period when the request omits `grace_secs`.
const DEFAULT_GRACE_HOURS: i64 = 24;
/// Upper bound on caller-supplied `grace_secs` (365 days) to prevent timestamp overflow DoS.
const MAX_GRACE_SECS: u64 = 365 * 24 * 3600;

const ERASURE_PATH: &str = "/v1/auth/privacy/erasure";
const STATUS_PATH: &str = "/v1/auth/privacy/erasure/{erasure_id}";
const CANCEL_PATH: &str = "/v1/auth/privacy/erasure/{erasure_id}/cancel";
const EXPORT_PATH: &str = "/v1/auth/privacy/export";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(ERASURE_PATH, post(request_erasure))
        .route(STATUS_PATH, get(erasure_status))
        .route(CANCEL_PATH, post(cancel_erasure))
        .route(EXPORT_PATH, get(export_personal_data))
}

/// Start step-by-step erasure for the authenticated person: `POST /v1/auth/privacy/erasure`.
///
/// Atomically marks the person `leaving`, bumps `security_epoch`, revokes active sessions and
/// one-time state, ends active agent delegations, and records the waiting erasure request.
#[utoipa::path(
    post,
    path = "/v1/auth/privacy/erasure",
    tag = "erasure",
    security(("bearer_auth" = [])),
    request_body = RequestErasureRequest,
    responses(
        (status = 202, description = "Subject erasure initiated and sessions revoked", body = ErasureStatusResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication required", body = ErrorResponse),
        (status = 409, description = "Erasure blocked by legal hold or conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn request_erasure(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Json(req): Json<RequestErasureRequest>,
) -> Result<impl IntoResponse, HttpAuthError> {
    let now = state.clock.now();
    let due_by = req
        .jurisdiction
        .map(|jurisdiction| jurisdiction.default_deadline(now));
    let grace = match req.grace_secs {
        Some(0) => Grace::None,
        Some(secs) if secs > MAX_GRACE_SECS => {
            return Err(HttpAuthError::bad_request(
                "invalid_request",
                "grace_secs exceeds maximum allowed period (365 days)",
            ));
        }
        Some(secs) => {
            let secs = i64::try_from(secs).map_err(|_| {
                HttpAuthError::bad_request("invalid_request", "grace period is too large")
            })?;
            Grace::Lasts(Duration::seconds(secs))
        }
        None => {
            let default = Duration::hours(DEFAULT_GRACE_HOURS);
            let span = due_by
                .map(|due| (due - now).min(default).max(Duration::zero()))
                .unwrap_or(default);
            if span <= Duration::zero() {
                Grace::None
            } else {
                Grace::Lasts(span)
            }
        }
    };

    let erasure = state
        .erasure
        .request_erasure(
            ErasureAsk {
                id: Uuid::new_v4(),
                person: user.person_id,
                by: By::Themself { fresh: true },
                grace,
                due_by,
            },
            now,
        )
        .await
        .map_err(HttpAuthError::from)?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::ErasureRequested,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid),
        ERASURE_PATH,
        "2xx",
    )
    .await;

    Ok((
        StatusCode::ACCEPTED,
        [(CACHE_CONTROL, "no-store")],
        Json(ErasureStatusResponse::from_erasure(&erasure, None, &[])),
    ))
}

/// Read the person-facing status of an erasure by its random id:
/// `GET /v1/auth/privacy/erasure/{erasure_id}`.
///
/// Requires no session because a leaving or erased person cannot sign in; exposes only stage,
/// dates, and hold reason codes (zero PII).
#[utoipa::path(
    get,
    path = "/v1/auth/privacy/erasure/{erasure_id}",
    tag = "erasure",
    params(
        ("erasure_id" = Uuid, Path, description = "Random erasure request identifier")
    ),
    responses(
        (status = 200, description = "Current person-facing stage of the erasure request", body = ErasureStatusResponse),
        (status = 404, description = "Erasure request not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn erasure_status(
    State(state): State<Arc<AuthRouterState>>,
    Path(erasure_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAuthError> {
    let snapshot = state
        .erasure
        .find_erasure(erasure_id)
        .await
        .map_err(HttpAuthError::from)?
        .ok_or_else(|| {
            HttpAuthError::from(AuthError::NotFound("erasure request not found".to_owned()))
        })?;
    Ok((
        StatusCode::OK,
        [(CACHE_CONTROL, "no-store")],
        Json(ErasureStatusResponse::from_erasure(
            &snapshot.erasure,
            snapshot.book.as_ref(),
            &snapshot.known_steps,
        )),
    ))
}

/// Verified caller identity for `POST /v1/auth/privacy/erasure/{erasure_id}/cancel`.
struct VerifiedCanceller {
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Option<String>,
}

/// Cancel a waiting erasure within the return window:
/// `POST /v1/auth/privacy/erasure/{erasure_id}/cancel`.
///
/// Because entering `leaving` revokes all active sessions, the person proves their identity with
/// fresh credentials (`tenant_id`, `identifier`, `password`, and `totp_code`/`recovery_code` when
/// TOTP is active). Active callers may alternatively authenticate with a fresh `Bearer` token and
/// an empty JSON body `{}`. Refuses strangers with a uniform `404 not_found` without revealing
/// whether `erasure_id` exists, and refuses once the erasure has left `Stage::Waiting`.
#[utoipa::path(
    post,
    path = "/v1/auth/privacy/erasure/{erasure_id}/cancel",
    tag = "erasure",
    params(
        ("erasure_id" = Uuid, Path, description = "Random erasure request identifier")
    ),
    request_body = CancelErasureRequest,
    responses(
        (status = 200, description = "Erasure cancelled within grace window and person restored", body = ErasureStatusResponse),
        (status = 400, description = "Invalid or mixed credentials", body = ErrorResponse),
        (status = 401, description = "Missing or invalid credentials", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication or second factor required", body = ErrorResponse),
        (status = 404, description = "Erasure request not found", body = ErrorResponse),
        (status = 409, description = "Erasure has passed the point of no return or is already over", body = ErrorResponse),
        (status = 421, description = "Unknown site host", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn cancel_erasure(
    State(state): State<Arc<AuthRouterState>>,
    Path(erasure_id): Path<Uuid>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    (OptionalPeerAddr(peer), headers, device, site): (
        OptionalPeerAddr,
        HeaderMap,
        ClientDevice,
        CurrentSite,
    ),
    Json(req): Json<CancelErasureRequest>,
) -> Result<impl IntoResponse, HttpAuthError> {
    let now = state.clock.now();
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let has_body_creds = req.tenant_id.is_some()
        || req.identifier.is_some()
        || req.password.is_some()
        || req.totp_code.is_some()
        || req.recovery_code.is_some();

    let caller = match fresh_auth {
        Some(outcome) => {
            if has_body_creds {
                return Err(AuthError::MixedCredentialsRejected.into());
            }
            let user = outcome?;
            VerifiedCanceller {
                tenant_id: user.tenant_id,
                person_id: user.person_id,
                session_id: Some(user.sid),
            }
        }
        None if has_body_creds => {
            let site = site.known()?;
            authenticate_leaving_person(&state, site, &device, &client_ip, req, now).await?
        }
        None => {
            return Err(HttpAuthError::unauthorized(
                "missing_credentials",
                "provide fresh credentials or a fresh Bearer token to cancel erasure",
            ));
        }
    };

    let snapshot = state
        .erasure
        .find_erasure(erasure_id)
        .await
        .map_err(HttpAuthError::from)?
        .filter(|snapshot| snapshot.erasure.person == caller.person_id)
        .ok_or_else(|| {
            HttpAuthError::from(AuthError::NotFound("erasure request not found".to_owned()))
        })?;

    // Check ownership first; `give_back` atomically enforces `Stage::Waiting` under the DB lock
    // and restores the person's prior status (`active` or `blocked`).
    let erasure = state
        .erasure
        .give_back(snapshot.erasure.id, now)
        .await
        .map_err(HttpAuthError::from)?;

    let mut event = AuthAuditEvent::new(
        caller.tenant_id,
        AuthAuditAction::ErasureCancelled,
        AuditOutcome::Success,
        now,
    )
    .with_actor(caller.person_id);
    if let Some(session_id) = caller.session_id {
        event = event.with_session(session_id);
    }
    record_audit_and_telemetry(&state, event, CANCEL_PATH, "2xx").await;

    Ok((
        StatusCode::OK,
        [(CACHE_CONTROL, "no-store")],
        Json(ErasureStatusResponse::from_erasure(&erasure, None, &[])),
    ))
}

/// Verify fresh password (and active TOTP / recovery code when enrolled) for a person whose
/// sessions were revoked upon entering `leaving`. Uses constant-time verification and the shared
/// guessing rate limiter so unknown accounts and wrong passwords are indistinguishable.
async fn authenticate_leaving_person(
    state: &AuthRouterState,
    site: &Site,
    device: &ClientDevice,
    client_ip: &str,
    req: CancelErasureRequest,
    now: DateTime<Utc>,
) -> Result<VerifiedCanceller, HttpAuthError> {
    state.sign_in_rules.require_start(&SignInProof::Password)?;
    let (Some(tenant_id), Some(identifier), Some(raw_password)) =
        (req.tenant_id, req.identifier, req.password)
    else {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "tenant_id, identifier, and password are required",
        ));
    };
    if identifier.trim().is_empty() || raw_password.is_empty() {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "identifier and password must not be empty",
        ));
    }
    if raw_password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidPasswordInput(format!(
            "password length exceeds {MAX_PASSWORD_BYTES} bytes"
        ))
        .into());
    }
    let totp_code = req
        .totp_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty());
    let recovery_code = req
        .recovery_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty());
    if totp_code.is_some() && recovery_code.is_some() {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "provide either totp_code or recovery_code, not both",
        ));
    }

    site.place_for(tenant_id)?;
    require_known_tenant(state, tenant_id, client_ip).await?;

    let contact = Contact::parse(&identifier, state.phone_country);
    if let Ok(contact) = &contact {
        state.sign_in_rules.require_address(contact.kind())?;
    }
    let subject = match &contact {
        Ok(contact) => {
            state
                .credentials
                .find_for_password(tenant_id, contact)
                .await?
        }
        Err(_) => None,
    };
    let owner = match &contact {
        Ok(contact) => state.contacts.find_by_contact(contact).await?,
        Err(_) => None,
    };
    let owner = owner.filter(|contact| contact.used_for == EntranceUse::SignIn);
    let login = contact
        .as_ref()
        .map_or_else(|_| identifier.trim(), Contact::key);
    let login_hash = domain_hash_hex(
        "oxi-auth.login-id.v1",
        login.to_ascii_lowercase().as_bytes(),
    );
    let guess = GuessRequest {
        method: GuessMethod::Password,
        tenant_id,
        subject: owner
            .as_ref()
            .map_or(GuessSubject::UnknownLogin(&login_hash), |owner| {
                GuessSubject::Person(owner.person_id)
            }),
        member: subject.as_ref().map(|subject| subject.member.person_id),
        device,
        site,
        client_ip,
        route_template: CANCEL_PATH,
        now,
    };
    let permit = guess.begin(state).await?;

    let password = SecretString::new(raw_password);
    let stored = subject
        .as_ref()
        .and_then(|subject| subject.password.as_ref());
    let check = match state
        .password_hasher
        .check_sign_in(
            password,
            stored.map(|stored| stored.hash.expose_secret().to_owned()),
        )
        .await
    {
        Ok(check) => check,
        Err(err) => return Err(guess.fail(state, permit, err).await),
    };
    let eligible = subject.as_ref().map(|subject| &subject.member).filter(|m| {
        m.status == MembershipStatus::Active
            && matches!(
                m.person_status,
                PersonStatus::Leaving | PersonStatus::Active
            )
    });
    let (PasswordCheck::Accepted { .. }, Some(member), Some(_)) = (check, eligible, stored) else {
        return Err(guess
            .fail(state, permit, AuthError::InvalidCredentials)
            .await);
    };
    permit.succeeded().await?;

    let ways = state
        .factors
        .ways_of(tenant_id, member.person_id)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;

    if let Some(active_totp) = state.factors.get_active_totp(member.person_id).await? {
        if totp_code.is_none() && recovery_code.is_none() {
            return Err(AuthError::StepUpRequired.into());
        }
        let mfa_guess = GuessRequest {
            method: GuessMethod::SecondFactor,
            tenant_id,
            subject: GuessSubject::Person(member.person_id),
            member: Some(member.person_id),
            device,
            site,
            client_ip,
            route_template: CANCEL_PATH,
            now,
        };
        if let Some(code) = totp_code {
            let secret = {
                let sealing = state.sealing_keys.read().map_err(|_| {
                    HttpAuthError::from(AuthError::SealingError("sealing lock poisoned".to_owned()))
                })?;
                TotpSecret::open_from_rest(
                    &sealing,
                    &active_totp.encrypted_seed,
                    &state.deployment_realm,
                    member.person_id,
                    active_totp.credential_version,
                    now,
                )
                .map_err(HttpAuthError::from)?
            };
            let mfa_permit = mfa_guess.begin(state).await?;
            let step = match state.totp.verify_code_pure(
                &secret,
                code,
                now,
                active_totp.last_accepted_step,
            ) {
                Ok(step) => step,
                Err(err) => return Err(mfa_guess.fail(state, mfa_permit, err).await),
            };
            if let Err(err) = state
                .factors
                .record_totp_step_durable(member.person_id, active_totp.credential_version, step)
                .await
            {
                return Err(mfa_guess.fail(state, mfa_permit, err).await);
            }
            mfa_permit.succeeded().await?;
            reopen_unknown_devices(
                &*state.attempts,
                member.person_id,
                GuessMethod::SecondFactor,
            )
            .await?;
        } else if let Some(code) = recovery_code {
            // A 128-bit recovery code is never blocked by TOTP's 100-failures-in-a-row lock.
            let mfa_permit = mfa_guess
                .begin_recovery_code(state, member.person_id)
                .await?;
            let mut set = RecoveryCodeSet::from_hashes(active_totp.recovery_code_hashes);
            let burned = match set.consume(code) {
                Ok(burned) => burned,
                Err(err) => return Err(mfa_guess.fail(state, mfa_permit, err).await),
            };
            if let Err(err) = state
                .factors
                .burn_recovery_code(member.person_id, &burned)
                .await
            {
                return Err(mfa_guess.fail(state, mfa_permit, err).await);
            }
            mfa_permit.succeeded().await?;
            reopen_unknown_devices(
                &*state.attempts,
                member.person_id,
                GuessMethod::SecondFactor,
            )
            .await?;
        }
    } else if ways.has_strong() || ways.second_step_required {
        // Accounts protected by a passkey or requiring a second step without TOTP cannot be
        // cancelled with a password alone.
        return Err(AuthError::StepUpRequired.into());
    }

    Ok(VerifiedCanceller {
        tenant_id,
        person_id: member.person_id,
        session_id: None,
    })
}

/// Export personal data held by the auth module for the authenticated person:
/// `GET /v1/auth/privacy/export`.
///
/// Strictly requires [`RequireFreshAuth`], returns `Cache-Control: no-store`, bounds every
/// exported collection to [`MAX_EXPORT_ITEMS`] (500) entries in deterministic order, excludes all
/// secrets/hashes/tokens/one-time codes and other people's data, and records an audit event.
#[utoipa::path(
    get,
    path = "/v1/auth/privacy/export",
    tag = "erasure",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Personal data export for the authenticated person (bounded to 500 items per collection)", body = PersonalDataExportResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication required", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn export_personal_data(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
) -> Result<impl IntoResponse, HttpAuthError> {
    let now = state.clock.now();
    let person = state
        .people
        .find_person(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;

    let contacts = state
        .contacts
        .contacts_of(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .into_iter()
        .take(MAX_EXPORT_ITEMS)
        .map(|stored| ExportedContact {
            id: stored.id,
            kind: stored.contact.kind(),
            value: stored.contact.entered().to_owned(),
            verified_at: stored.verified_at,
            is_primary: stored.is_primary,
            used_for: stored.used_for.as_str().to_owned(),
        })
        .collect();

    let memberships = state
        .memberships
        .memberships_of(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .into_iter()
        .take(MAX_EXPORT_ITEMS)
        .map(|membership| ExportedMembership {
            tenant_id: membership.tenant_id,
            membership_id: membership.membership_id,
            status: membership.status.as_str().to_owned(),
        })
        .collect();

    let consents_raw = state
        .consents
        .consents_of(user.person_id)
        .await
        .map_err(HttpAuthError::from)?;
    let consent_entries: Vec<_> = consents_raw.entries().take(MAX_EXPORT_ITEMS).collect();
    let keys: BTreeSet<DocumentKey> = consent_entries
        .iter()
        .map(|entry| entry.document.clone())
        .collect();
    let documents = if keys.is_empty() {
        Vec::new()
    } else {
        state
            .consents
            .documents(keys.into_iter().collect())
            .await
            .map_err(HttpAuthError::from)?
    };
    let consents = consent_entries
        .into_iter()
        .map(|entry| {
            let document = documents
                .iter()
                .find(|doc| *doc.key() == entry.document)
                .ok_or_else(|| {
                    HttpAuthError::from(AuthError::Serialization(
                        "a consent without its document".to_owned(),
                    ))
                })?;
            let accepted = if entry.is_withdrawal() {
                None
            } else {
                let proof = Proof::of(entry, document).map_err(|err| {
                    HttpAuthError::from(AuthError::Serialization(err.to_string()))
                })?;
                Some(AcceptedText {
                    label: proof.version.into(),
                    language: proof.language.into(),
                    digest: proof.digest.into(),
                    link: proof.link.into(),
                    lasts_until: proof.lasts_until,
                })
            };
            Ok(ExportedConsent {
                code: entry.document.code.to_string(),
                organization_id: entry.document.organization,
                at: entry.at,
                method: entry.method.to_string(),
                basis: match &entry.speaker {
                    Speaker::Person => None,
                    Speaker::Representative { basis, .. } => Some(basis.to_string()),
                },
                accepted,
            })
        })
        .collect::<Result<Vec<_>, HttpAuthError>>()?;

    let sessions = state
        .sessions
        .list_active_sessions_of(user.person_id, now)
        .await
        .map_err(HttpAuthError::from)?
        .into_iter()
        .take(MAX_EXPORT_ITEMS)
        .map(|session| ExportedSession {
            session_id: session.id,
            tenant_id: session.tenant_id,
            place_id: session.place_id,
            client_id: session.client_id,
            origin: session.origin,
            platform: session.platform,
            methods: session.methods,
            authenticated_at: session.authenticated_at,
            last_seen_at: session.last_seen_at,
            idle_expires_at: session.idle_expires_at,
            expires_at: session.expires_at,
            locked_at: session.locked_at,
        })
        .collect();

    let external_identities = state
        .credentials
        .list_external_identities(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .into_iter()
        .take(MAX_EXPORT_ITEMS)
        .map(|ext| ExportedExternalIdentity {
            id: ext.id,
            provider_kind: ext.provider_kind,
            issuer: ext.issuer,
            subject: ext.subject,
            used_for: ext.used_for.as_str().to_owned(),
            linked_at: ext.linked_at,
        })
        .collect();

    let passkeys = state
        .factors
        .list_passkeys(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .into_iter()
        .take(MAX_EXPORT_ITEMS)
        .map(|passkey| ExportedPasskey {
            id: passkey.id,
            rp_id: passkey.rp_id,
            label: passkey.label,
            backup_eligible: passkey.backup_eligible,
            backup_state: passkey.backup_state,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
        })
        .collect();

    let open_erasure = state
        .erasure
        .find_open_erasure_of(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
        .map(|snapshot| {
            ErasureStatusResponse::from_erasure(
                &snapshot.erasure,
                snapshot.book.as_ref(),
                &snapshot.known_steps,
            )
        });

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::PersonalDataExported,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid),
        EXPORT_PATH,
        "2xx",
    )
    .await;

    let response = PersonalDataExportResponse {
        exported_at: now,
        profile: ExportedProfile {
            person_id: person.id,
            status: person.status.as_str().to_owned(),
            display_name: person.display_name,
            name_confirmed_at: person.name_confirmed_at,
            locale: person.locale,
            created_at: person.created_at,
        },
        contacts,
        memberships,
        consents,
        sessions,
        external_identities,
        passkeys,
        open_erasure,
    };

    Ok((
        StatusCode::OK,
        [(CACHE_CONTROL, "no-store")],
        Json(response),
    ))
}
