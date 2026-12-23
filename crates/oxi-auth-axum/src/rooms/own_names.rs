//! Starting a sign-in by a name the project has given to a person, such as a member card number.
//!
//! A name proves nothing: it is printed on the card. This room only looks up whom the name belongs
//! to and sends a one-time code to their main proved email. The client submits the code at
//! `POST /v1/auth/login/code`, where the usual second step and trusted-place rules apply.
//!
//! Unless the project explicitly enables `shows_masked_email` together with
//! `tells_unknown_address`, the answer is returned before the lookup so that neither the body nor
//! the response time reveals which names exist.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use oxi_auth_core::contact::Email;
use oxi_auth_core::dto::{ErrorResponse, OwnNameStartRequest, OwnNameStartResponse};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::mail::Language;
use oxi_auth_core::one_time::CodeClaim;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{
    ChallengeAction, DynPersonFinder, MembershipStore, PeopleStore, PersonFinder, TypedName,
};
use oxi_auth_core::secret::domain_hash_hex;
use oxi_auth_core::sign_in::FirstStep;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::codes::{CODE_TTL, CodeOrder, Letter, new_challenge_id};
use crate::rooms::shared::issue::whereabouts_of;
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::member_code::{MemberCode, main_email};
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const START_PATH: &str = "/v1/auth/own/{way}/start";

/// How long the module waits for the project's finder before giving up.
const FIND_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on following `merged_into` links so a broken chain cannot loop forever.
const MAX_MERGE_HOPS: usize = 8;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new().route(START_PATH, post(start))
}

enum FoundPerson {
    Known(Uuid),
    Unknown,
    Failed,
}

struct BackgroundStart {
    state: Arc<AuthRouterState>,
    finder: Arc<DynPersonFinder<'static>>,
    way: String,
    tenant_id: Uuid,
    place_id: Uuid,
    name: TypedName,
    language: Option<Language>,
    device: ClientDevice,
    client_ip: String,
    now: DateTime<Utc>,
    challenge_id: String,
}

/// Start sign-in by a project-defined name: `POST /v1/auth/own/{way}/start`.
#[utoipa::path(
    post,
    path = "/v1/auth/own/{way}/start",
    tag = "sign_in",
    params(
        ("way" = String, Path, description = "Project-defined sign-in way name (for example `card`)"),
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
    ),
    request_body = OwnNameStartRequest,
    responses(
        (status = 200, description = "Sign-in challenge created; submit the emailed code to `/v1/auth/login/code`", body = OwnNameStartResponse),
        (status = 400, description = "Invalid name format", body = ErrorResponse),
        (status = 401, description = "Unknown tenant or site mismatch", body = ErrorResponse),
        (status = 403, description = "Own-name sign-in way is turned off, challenge required, or member requires a trusted place (when `shows_masked_email` and `tells_unknown_address` are both enabled)", body = ErrorResponse),
        (status = 404, description = "Name unknown (only when `shows_masked_email` and `tells_unknown_address` are both enabled)", body = ErrorResponse),
        (status = 421, description = "Request host is not a configured site", body = ErrorResponse),
        (status = 429, description = "Per-name or per-network rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail sender or person finder unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn start(
    State(state): State<Arc<AuthRouterState>>,
    Path(way): Path<String>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<OwnNameStartRequest>,
) -> Result<Json<OwnNameStartResponse>, HttpAuthError> {
    if !state.sign_in_rules.is_open(FirstStep::Own)
        || !state.sign_in_rules.is_open(FirstStep::EmailCode)
    {
        return Err(AuthError::WayTurnedOff.into());
    }
    let Some(finder) = state.finders.get(&way).cloned() else {
        return Err(AuthError::WayTurnedOff.into());
    };

    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);

    // Evaluate ChallengeGate before touching attempt stores, PostgreSQL, or the project's finder.
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::OwnNameStart,
        &client_ip,
        site.host(),
    )
    .await?;

    // Rate-limit the source network before touching PostgreSQL or validating the name so bursts
    // of malformed names or bogus tenant IDs cannot bypass network throttling.
    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("own_name_ip:{ip_hash}"),
        state.own_name_network_limit(),
        None,
        START_PATH,
        now,
    )
    .await?;

    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    let place_id = site.place_for(req.tenant_id)?;
    let name = TypedName::parse(&req.name)?;

    let name_hash = domain_hash_hex(
        "oxi-auth.own-name-rl.v1",
        format!("{}:{way}:{}", req.tenant_id, name.as_str().to_lowercase()).as_bytes(),
    );
    enforce_rate_limit(
        &state,
        &format!("own_name:{name_hash}"),
        state.own_name_rate_limit,
        Some(req.tenant_id),
        START_PATH,
        now,
    )
    .await?;

    if state.mail_sender.is_none() {
        return Err(AuthError::StoreUnavailable("mail sender is not configured".to_owned()).into());
    }

    let expires_in_secs = u64::try_from(CODE_TTL.num_seconds().max(1)).unwrap_or(600);
    let show_masked =
        state.people_rules.shows_masked_email && state.people_rules.tells_unknown_address;

    if show_masked {
        let check = NetworkCheck {
            area: "unknown_name",
            client_ip: &client_ip,
            tenant_id: Some(req.tenant_id),
            route_template: START_PATH,
            now,
        };
        let lookup = async {
            match run_finder(finder.as_ref(), req.tenant_id, &name).await {
                FoundPerson::Known(person_id) => {
                    let Some((member, email)) =
                        resolve_member(&state, req.tenant_id, person_id).await?
                    else {
                        return Err(AuthError::NameUnknown.into());
                    };
                    if !allowed_from_here(&state, req.tenant_id, &member, &device, now).await? {
                        return Err(AuthError::NotFromTrustedPlace.into());
                    }
                    Ok((member, email))
                }
                FoundPerson::Unknown => Err(AuthError::NameUnknown.into()),
                FoundPerson::Failed => {
                    Err(AuthError::StoreUnavailable("person finder unavailable".to_owned()).into())
                }
            }
        };
        let (member, email) = judged_by_failures(&state, check, lookup).await?;
        let challenge_id = MemberCode {
            member: &member,
            place_id,
            purpose: EmailOtpPurpose::SignIn,
            claim: Some(CodeClaim::OwnWay(way)),
            language: req.language,
            letter: Letter::BeforeTheAnswer,
            device: &device,
            client_ip: &client_ip,
            route_template: START_PATH,
            now,
        }
        .send(&state, &email)
        .await?;
        return Ok(Json(OwnNameStartResponse {
            challenge_id,
            expires_in_secs,
            masked_email: Some(email.masked()),
        }));
    }

    let challenge_id = new_challenge_id();
    let job = BackgroundStart {
        state: Arc::clone(&state),
        finder,
        way,
        tenant_id: req.tenant_id,
        place_id,
        name,
        language: req.language,
        device,
        client_ip,
        now,
        challenge_id: challenge_id.clone(),
    };
    state.background.start(run_in_background(job));

    Ok(Json(OwnNameStartResponse {
        challenge_id,
        expires_in_secs,
        masked_email: None,
    }))
}

async fn run_in_background(job: BackgroundStart) {
    let outcome = match run_finder(job.finder.as_ref(), job.tenant_id, &job.name).await {
        FoundPerson::Known(person_id) => {
            match resolve_member(&job.state, job.tenant_id, person_id).await {
                Ok(Some((member, email))) => {
                    match allowed_from_here(
                        &job.state,
                        job.tenant_id,
                        &member,
                        &job.device,
                        job.now,
                    )
                    .await
                    {
                        Ok(true) => send_for_member(job, &member, &email).await,
                        Ok(false) => send_for_unknown(job).await,
                        Err(err) => Err(err),
                    }
                }
                Ok(None) => send_for_unknown(job).await,
                Err(err) => Err(err.into()),
            }
        }
        FoundPerson::Unknown => send_for_unknown(job).await,
        FoundPerson::Failed => return,
    };
    if let Err(err) = outcome
        && err.status.is_server_error()
        && err.code == AuthError::StoreUnavailable(String::new()).code()
    {
        tracing::error!(
            name: "store_unavailable",
            target: "oxi_auth.request",
            route_template = START_PATH,
            error_category = "database",
            "own-name sign-in failed after the answer because a store was unavailable"
        );
    }
}

async fn run_finder(
    finder: &DynPersonFinder<'static>,
    tenant_id: Uuid,
    name: &TypedName,
) -> FoundPerson {
    match tokio::time::timeout(FIND_TIMEOUT, finder.find(tenant_id, name)).await {
        Ok(Ok(Some(person_id))) => FoundPerson::Known(person_id),
        Ok(Ok(None)) => FoundPerson::Unknown,
        Err(_) => {
            tracing::error!(
                name: "person_finder_failed",
                target: "oxi_auth.request",
                route_template = START_PATH,
                error_category = "timeout",
                "the project's person finder timed out"
            );
            FoundPerson::Failed
        }
        Ok(Err(_)) => {
            tracing::error!(
                name: "person_finder_failed",
                target: "oxi_auth.request",
                route_template = START_PATH,
                error_category = "upstream",
                "the project's person finder returned an error"
            );
            FoundPerson::Failed
        }
    }
}

/// Check whether `device` is allowed to start sign-in for `member` under `only_from_trusted`.
async fn allowed_from_here(
    state: &AuthRouterState,
    tenant_id: Uuid,
    member: &Member,
    device: &ClientDevice,
    now: DateTime<Utc>,
) -> Result<bool, HttpAuthError> {
    if !member.only_from_trusted {
        return Ok(true);
    }
    let from = whereabouts_of(state, tenant_id, device, now).await?;
    Ok(from.lets_in(member.only_from_trusted))
}

/// Follow merged records up to [`MAX_MERGE_HOPS`], check active membership in `tenant_id`, and
/// return the member together with their main proved email.
async fn resolve_member(
    state: &AuthRouterState,
    tenant_id: Uuid,
    person_id: Uuid,
) -> AuthResult<Option<(Member, Email)>> {
    let Some(person_id) = resolve_person(state, person_id).await? else {
        return Ok(None);
    };
    let Some(member) = state
        .memberships
        .find_member(tenant_id, person_id)
        .await?
        .filter(Member::is_active)
    else {
        return Ok(None);
    };
    let Some(email) = main_email(state, member.person_id).await? else {
        return Ok(None);
    };
    Ok(Some((member, email)))
}

async fn resolve_person(state: &AuthRouterState, mut person_id: Uuid) -> AuthResult<Option<Uuid>> {
    for _ in 0..=MAX_MERGE_HOPS {
        let Some(person) = state.people.find_person(person_id).await? else {
            return Ok(None);
        };
        match person.merged_into {
            Some(target) => person_id = target,
            None => return Ok(Some(person.id)),
        }
    }
    Ok(None)
}

async fn send_for_member(
    job: BackgroundStart,
    member: &Member,
    email: &Email,
) -> Result<(), HttpAuthError> {
    MemberCode {
        member,
        place_id: job.place_id,
        purpose: EmailOtpPurpose::SignIn,
        claim: Some(CodeClaim::OwnWay(job.way)),
        language: job.language,
        letter: Letter::BeforeTheAnswer,
        device: &job.device,
        client_ip: &job.client_ip,
        route_template: START_PATH,
        now: job.now,
    }
    .send_to(&job.state, email, &job.challenge_id)
    .await
}

async fn send_for_unknown(job: BackgroundStart) -> Result<(), HttpAuthError> {
    let email = unknown_email(job.tenant_id, &job.way, &job.name)?;
    CodeOrder {
        tenant_id: job.tenant_id,
        place_id: job.place_id,
        person_id: None,
        email: &email,
        purpose: EmailOtpPurpose::SignIn,
        claim: Some(CodeClaim::OwnWay(job.way)),
        kind: EmailOtpPurpose::SignIn.into(),
        language: job.language,
        letter: Letter::None,
        device: Some(&job.device),
        client_ip: &job.client_ip,
        route_template: START_PATH,
        now: job.now,
    }
    .send_as(&job.state, &job.challenge_id)
    .await
}

/// Deterministic synthetic email derived from the unknown name, so unknown names go through the
/// same `CodeOrder` path without ever sending a letter.
fn unknown_email(tenant_id: Uuid, way: &str, name: &TypedName) -> AuthResult<Email> {
    let digest = domain_hash_hex(
        "oxi-auth.own-name-unknown.v1",
        format!("{tenant_id}:{way}:{}", name.as_str()).as_bytes(),
    );
    let local = digest.get(..32).unwrap_or(digest.as_str());
    Email::parse(&format!("{local}@own-name.invalid")).map_err(AuthError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_name_makes_a_valid_synthetic_email() {
        let tenant = Uuid::now_v7();
        let a = TypedName::parse(crate::test_text::get("card_upper")).unwrap();
        let b = TypedName::parse(crate::test_text::get("card_lower")).unwrap();
        let email_a = unknown_email(tenant, "card", &a).unwrap();
        let email_b = unknown_email(tenant, "card", &b).unwrap();
        assert_eq!(email_a, unknown_email(tenant, "card", &a).unwrap());
        assert_ne!(email_a, email_b);
        assert!(email_a.key().ends_with("@own-name.invalid"));
    }
}
