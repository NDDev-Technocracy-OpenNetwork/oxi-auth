//! Consents: what a person has to accept, accepting, taking back, and consents from before the
//! account.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::consent::{
    Ask, Consents, Demand, Document, DocumentKey, Due, PendingSecret, Proof, Refusal, Speaker,
    WhoseWord, Why, Withdrawal, WordError,
};
use oxi_auth_core::dto::{
    AcceptConsentRequest, AcceptedText, ClaimConsentsRequest, ClaimConsentsResponse, ConsentAsk,
    ConsentEntry, ConsentFrom, ConsentHistoryResponse, ConsentReason, ConsentText,
    ConsentsDueResponse, EarlyConsentRequest, EarlyConsentResponse, ErrorResponse,
    WithdrawConsentRequest, WithdrawConsentResponse,
};
use oxi_auth_core::ports::{AcceptanceSpec, ConsentPolicy, ConsentStore, SpokenBy, WithdrawalSpec};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::secret::domain_hash_hex;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{InteractiveUserExtractor, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::limits::{enforce_rate_limit, require_known_tenant};
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const EARLY: &str = "/v1/auth/consents/early";
const EARLY_DUE: &str = "/v1/auth/consents/early/due";

/// Routes of this room.
///
/// Nothing here goes to the audit log. A row with the person and the same moment would lead to the
/// consent after the person is erased; the ledger of consents is a journal itself.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/consents", get(history))
        .route("/v1/auth/consents/due", get(due))
        .route("/v1/auth/consents/accept", post(accept))
        .route("/v1/auth/consents/withdraw", post(withdraw))
        .route("/v1/auth/consents/claim", post(claim))
        .route(EARLY_DUE, get(early_due))
        .route(EARLY, post(accept_early))
}

#[derive(Deserialize)]
pub(crate) struct About {
    /// The person the caller decides for. Not set for oneself.
    #[serde(default)]
    person: Option<Uuid>,
}

#[derive(Deserialize)]
pub(crate) struct Newcomer {
    tenant_id: Uuid,
}

/// `GET /v1/auth/consents`: what the person has said, with the text of every acceptance.
#[utoipa::path(
    get,
    path = "/v1/auth/consents",
    tag = "consents",
    security(("bearer_auth" = [])),
    params(
        ("person" = Option<Uuid>, Query, description = "Person the caller represents; omit for oneself")
    ),
    responses(
        (status = 200, description = "Chronological consent history", body = ConsentHistoryResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Not a representative of the requested person", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn history(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Query(about): Query<About>,
) -> Result<Json<ConsentHistoryResponse>, HttpAuthError> {
    let (person, _) = speaker(&state, &user, about.person).await?;
    let consents = state.consents.consents_of(person).await?;
    let visible: Vec<_> = consents
        .entries()
        .filter(|entry| {
            entry
                .document
                .organization
                .is_none_or(|org| org == user.tenant_id)
        })
        .collect();
    let keys: BTreeSet<DocumentKey> = visible.iter().map(|e| e.document.clone()).collect();
    let documents = state.consents.documents(keys.into_iter().collect()).await?;
    let entries = visible
        .into_iter()
        .map(|entry| {
            let document = documents
                .iter()
                .find(|document| *document.key() == entry.document)
                .ok_or_else(|| internal("a consent without its document"))?;
            let accepted = if entry.is_withdrawal() {
                None
            } else {
                let proof = Proof::of(entry, document).map_err(internal)?;
                Some(AcceptedText {
                    label: proof.version.into(),
                    language: proof.language.into(),
                    digest: proof.digest.into(),
                    link: proof.link.into(),
                    lasts_until: proof.lasts_until,
                })
            };
            Ok(ConsentEntry {
                code: entry.document.code.to_string(),
                of_organization: entry.document.organization.is_some(),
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
    Ok(Json(ConsentHistoryResponse { entries }))
}

/// `GET /v1/auth/consents/due`: what the person still has to accept.
#[utoipa::path(
    get,
    path = "/v1/auth/consents/due",
    tag = "consents",
    security(("bearer_auth" = [])),
    params(
        ("person" = Option<Uuid>, Query, description = "Person the caller represents; omit for oneself")
    ),
    responses(
        (status = 200, description = "Mandatory and optional consents currently due", body = ConsentsDueResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Not a representative of the requested person", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn due(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Query(about): Query<About>,
) -> Result<Json<ConsentsDueResponse>, HttpAuthError> {
    let (person, _) = speaker(&state, &user, about.person).await?;
    let demands = state
        .consent_policy
        .demands(Some(person), user.tenant_id)
        .await?;
    let consents = state.consents.consents_of(person).await?;
    answer_due(&state, &consents, &demands).await
}

/// `GET /v1/auth/consents/early/due`: the same for somebody who has no account yet.
#[utoipa::path(
    get,
    path = "/v1/auth/consents/early/due",
    tag = "consents",
    params(
        ("tenant_id" = Uuid, Query, description = "Organization identifier")
    ),
    responses(
        (status = 200, description = "Consents required prior to account creation", body = ConsentsDueResponse),
        (status = 401, description = "Unknown organization", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn early_due(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Query(newcomer): Query<Newcomer>,
) -> Result<Json<ConsentsDueResponse>, HttpAuthError> {
    site.known()?.place_for(newcomer.tenant_id)?;
    limit_stranger(&state, peer, &headers, newcomer.tenant_id, EARLY_DUE).await?;
    let demands = state
        .consent_policy
        .demands(None, newcomer.tenant_id)
        .await?;
    answer_due(&state, &Consents::nobody(), &demands).await
}

async fn answer_due(
    state: &AuthRouterState,
    consents: &Consents,
    demands: &[Demand],
) -> Result<Json<ConsentsDueResponse>, HttpAuthError> {
    let keys: BTreeSet<DocumentKey> = demands.iter().map(|d| d.document.clone()).collect();
    let documents: Vec<Document> = state.consents.documents(keys.into_iter().collect()).await?;
    let due: Due<'_> = consents
        .due(demands, &documents, state.clock.now())
        .map_err(internal)?;
    let told = |asks: &[Ask<'_>]| asks.iter().map(ask).collect();
    Ok(Json(ConsentsDueResponse {
        complete: due.lets_in(),
        mandatory: told(&due.mandatory),
        optional: told(&due.optional),
    }))
}

fn ask(ask: &Ask<'_>) -> ConsentAsk {
    ConsentAsk {
        code: ask.document.code.to_string(),
        of_organization: ask.document.organization.is_some(),
        version: ask.version.number,
        label: ask.version.label.to_string(),
        texts: ask
            .version
            .texts
            .iter()
            .map(|text| ConsentText {
                language: text.language.to_string(),
                digest: text.digest.to_string(),
                link: text.link.to_string(),
            })
            .collect(),
        from: match ask.whose {
            WhoseWord::Person => ConsentFrom::Person,
            WhoseWord::Representative => ConsentFrom::Representative,
            WhoseWord::Anyone => ConsentFrom::Anyone,
        },
        reason: match ask.why {
            Why::NeverAccepted => ConsentReason::NeverAccepted,
            Why::Withdrawn => ConsentReason::Withdrawn,
            Why::NewVersion => ConsentReason::NewVersion,
            Why::Ended => ConsentReason::Ended,
            Why::OtherSpeaker => ConsentReason::OtherSpeaker,
        },
    }
}

/// `POST /v1/auth/consents/accept`.
#[utoipa::path(
    post,
    path = "/v1/auth/consents/accept",
    tag = "consents",
    security(("bearer_auth" = [])),
    request_body = AcceptConsentRequest,
    responses(
        (status = 204, description = "Consent recorded"),
        (status = 400, description = "Invalid consent parameters", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Not a representative of the requested person", body = ErrorResponse),
        (status = 404, description = "Document or version not found", body = ErrorResponse),
        (status = 409, description = "Consent conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn accept(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Json(req): Json<AcceptConsentRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let (person, by) = speaker(&state, &user, req.person).await?;
    let spec = AcceptanceSpec {
        document: document(req.code, req.of_organization, user.tenant_id)?,
        request: req.request,
        version: req.version,
        language: req.language.try_into().map_err(bad_word)?,
        method: req.method.try_into().map_err(bad_word)?,
    };
    state
        .consents
        .accept(person, spec, by, state.clock.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/consents/withdraw`. Whether the consent was mandatory is in the answer: the
/// application then tells the person what follows.
#[utoipa::path(
    post,
    path = "/v1/auth/consents/withdraw",
    tag = "consents",
    security(("bearer_auth" = [])),
    request_body = WithdrawConsentRequest,
    responses(
        (status = 200, description = "Consent withdrawal outcome", body = WithdrawConsentResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Not a representative of the requested person", body = ErrorResponse),
        (status = 409, description = "Consent conflict", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn withdraw(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Json(req): Json<WithdrawConsentRequest>,
) -> Result<Json<WithdrawConsentResponse>, HttpAuthError> {
    let (person, by) = speaker(&state, &user, req.person).await?;
    let spec = WithdrawalSpec {
        document: document(req.code, req.of_organization, user.tenant_id)?,
        request: req.request,
        method: req.method.try_into().map_err(bad_word)?,
    };
    let rule = state
        .consent_policy
        .withdrawal_rule(person, &spec.document)
        .await?;
    let withdrawal = state
        .consents
        .withdraw(person, spec, by, rule, state.clock.as_ref())
        .await?;
    Ok(Json(WithdrawConsentResponse {
        withdrawn: withdrawal != Withdrawal::NothingStands,
        mandatory: matches!(withdrawal, Withdrawal::Mandatory(_)),
    }))
}

/// `POST /v1/auth/consents/early`: accept before there is an account.
#[utoipa::path(
    post,
    path = "/v1/auth/consents/early",
    tag = "consents",
    request_body = EarlyConsentRequest,
    responses(
        (status = 200, description = "Pre-registration consent recorded and secret returned", body = EarlyConsentResponse),
        (status = 400, description = "Invalid consent parameters", body = ErrorResponse),
        (status = 401, description = "Unknown organization", body = ErrorResponse),
        (status = 404, description = "Document, version, or pending secret not found", body = ErrorResponse),
        (status = 409, description = "Consent conflict", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn accept_early(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<EarlyConsentRequest>,
) -> Result<Json<EarlyConsentResponse>, HttpAuthError> {
    site.known()?.place_for(req.tenant_id)?;
    limit_stranger(&state, peer, &headers, req.tenant_id, EARLY).await?;
    let secret = match &req.secret {
        Some(secret) => parse_secret(secret)?,
        None => PendingSecret::generate(),
    };
    let spec = AcceptanceSpec {
        document: document(req.code, req.of_organization, req.tenant_id)?,
        request: req.request,
        version: req.version,
        language: req.language.try_into().map_err(bad_word)?,
        method: req.method.try_into().map_err(bad_word)?,
    };
    let waits = state.consent_policy.early_consents_wait();
    state
        .consents
        .accept_early(&secret, spec, waits, state.clock.as_ref())
        .await?;
    Ok(Json(EarlyConsentResponse {
        secret: secret.expose().to_owned(),
    }))
}

/// `POST /v1/auth/consents/claim`: the person who has just registered gets what they accepted.
#[utoipa::path(
    post,
    path = "/v1/auth/consents/claim",
    tag = "consents",
    security(("bearer_auth" = [])),
    request_body = ClaimConsentsRequest,
    responses(
        (status = 200, description = "Number of pre-registration consents claimed", body = ClaimConsentsResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 404, description = "Pending consent bundle not found or expired", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn claim(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Json(req): Json<ClaimConsentsRequest>,
) -> Result<Json<ClaimConsentsResponse>, HttpAuthError> {
    let secret = parse_secret(&req.secret)?;
    let claimed = state
        .consents
        .claim_early(
            user.person_id,
            user.tenant_id,
            &secret,
            state.clock.as_ref(),
        )
        .await?;
    Ok(Json(ClaimConsentsResponse { claimed }))
}

/// Whose consents these are and who speaks. On what basis somebody decides for another person comes
/// from the project and never from the request.
async fn speaker(
    state: &AuthRouterState,
    user: &InteractiveUser,
    about: Option<Uuid>,
) -> Result<(Uuid, SpokenBy), HttpAuthError> {
    let Some(person) = about.filter(|person| *person != user.person_id) else {
        return Ok((user.person_id, SpokenBy::Person));
    };
    match state
        .consent_policy
        .representation(user.person_id, person)
        .await?
    {
        Some(representation) => Ok((
            person,
            SpokenBy::Representative {
                person: user.person_id,
                representation,
            },
        )),
        None => Err(HttpAuthError::from(AuthError::AccessDenied(
            "not a representative of this person".to_owned(),
        ))),
    }
}

/// The organization comes from the session, so nobody can speak to another one.
fn document(
    code: String,
    of_organization: bool,
    organization: Uuid,
) -> Result<DocumentKey, HttpAuthError> {
    Ok(DocumentKey {
        organization: of_organization.then_some(organization),
        code: code.try_into().map_err(bad_word)?,
    })
}

async fn limit_stranger(
    state: &AuthRouterState,
    peer: Option<std::net::SocketAddr>,
    headers: &HeaderMap,
    tenant_id: Uuid,
    route: &'static str,
) -> Result<(), HttpAuthError> {
    let now = state.clock.now();
    let client_ip = resolve_client_ip(peer, headers, &state.trusted_proxies);
    require_known_tenant(state, tenant_id, &client_ip).await?;
    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        state,
        &format!("early_consent:{tenant_id}:{ip_hash}"),
        state.network_requests,
        Some(tenant_id),
        route,
        now,
    )
    .await
}

fn parse_secret(secret: &str) -> Result<PendingSecret, HttpAuthError> {
    // The same answer as to a wrong or an expired one.
    PendingSecret::parse(secret)
        .map_err(|_| HttpAuthError::from(AuthError::from(Refusal::NothingPending)))
}

fn bad_word(error: impl Into<WordError>) -> HttpAuthError {
    HttpAuthError::bad_request("invalid_request", error.into().to_string())
}

/// The settings or the tables are wrong. The person learns only that it does not work.
fn internal(error: impl std::fmt::Display) -> HttpAuthError {
    HttpAuthError::from(AuthError::Serialization(error.to_string()))
}
