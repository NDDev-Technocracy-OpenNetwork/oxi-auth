//! Reading and exporting the organization's audit log.
//!
//! Only people with `auth.journal.view` may read the log, and only at places where that right
//! works (`Rights::places_with`). Entries without a place are visible only to someone who holds
//! `auth.journal.view` at the root of the organization.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_core::Stream;
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{
    ActionCode, AuditAbout, AuditActor, AuditCursor, AuditEntry, AuditError, AuditQuery,
    AuditRecord, AuditSubject, is_valid_audit_timestamp,
};
use oxi_auth_core::dto::{
    AuditEntryView, AuditExportQuery, AuditListQuery, AuditPageResponse, ErrorResponse,
};
use oxi_auth_core::ports::{AuditStore, PlaceStore, RoleStore};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::{Access, Confirmation, PlaceTree, Question, auth};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, InteractiveUserExtractor};
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::state::AuthRouterState;

const AUDIT_PATH: &str = "/v1/auth/audit";
const EXPORT_PATH: &str = "/v1/auth/audit/export";
const USUAL_PAGE: u16 = 100;
const LONGEST_PAGE: u16 = 500;
const EXPORT_BUFFER_CHUNKS: usize = 2;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(AUDIT_PATH, get(list_audit))
        .route(EXPORT_PATH, get(export_audit))
}

struct RawFilters {
    place_id: Option<Uuid>,
    subject_kind: Option<String>,
    subject_id: Option<String>,
    actor_id: Option<Uuid>,
    on_behalf_of: Option<Uuid>,
    target_id: Option<Uuid>,
    action: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    cursor: Option<String>,
}

struct ParsedFilters {
    about: AuditAbout,
    action: Option<ActionCode>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    before: Option<AuditCursor>,
}

struct VisibilityScope {
    places: Option<Vec<Uuid>>,
    include_placeless: bool,
}

/// Paginated audit log search: `GET /v1/auth/audit`.
#[utoipa::path(
    get,
    path = "/v1/auth/audit",
    tag = "audit",
    security(("bearer_auth" = [])),
    params(AuditListQuery),
    responses(
        (status = 200, description = "Page of organization audit log entries", body = AuditPageResponse),
        (status = 400, description = "Invalid filter or cursor", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.journal.view permission", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_audit(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Query(params): Query<AuditListQuery>,
) -> Result<Json<AuditPageResponse>, HttpAuthError> {
    enforce_rate_limit(
        &state,
        &format!("audit_list:{}:{}", user.tenant_id, user.person_id),
        RateLimitPolicy::audit_read_default(),
        Some(user.tenant_id),
        AUDIT_PATH,
        state.clock.now(),
    )
    .await?;
    let raw = RawFilters {
        place_id: params.place_id,
        subject_kind: params.subject_kind,
        subject_id: params.subject_id,
        actor_id: params.actor_id,
        on_behalf_of: params.on_behalf_of,
        target_id: params.target_id,
        action: params.action,
        since: params.since,
        until: params.until,
        cursor: params.cursor,
    };
    let scope = resolve_scope(&state, &user, raw.place_id).await?;
    if params.limit == Some(0) {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "limit must be at least 1",
        ));
    }
    let limit = params.limit.unwrap_or(USUAL_PAGE).min(LONGEST_PAGE);
    let parsed = parse_filters(raw)?;
    let query = AuditQuery {
        about: parsed.about,
        places: scope.places,
        include_placeless: scope.include_placeless,
        action: parsed.action,
        since: parsed.since,
        until: parsed.until,
        before: parsed.before,
        limit,
    };
    let records = state.audit.read_audit(user.tenant_id, query).await?;
    let entries: Vec<AuditEntryView> = records.into_iter().map(AuditEntryView::from).collect();
    let next_cursor = if entries.len() == usize::from(limit) {
        entries.last().map(|entry| entry.cursor.clone())
    } else {
        None
    };
    Ok(Json(AuditPageResponse {
        entries,
        next_cursor,
    }))
}

/// Streaming NDJSON export in cursor-paginated chunks: `GET /v1/auth/audit/export`.
///
/// The first chunk is read before `200 OK` headers are sent so authorization, validation, and
/// immediate database errors return normal JSON [`HttpAuthError`] responses. Subsequent chunks
/// stream with bounded backpressure so memory stays constant regardless of export size.
#[utoipa::path(
    get,
    path = "/v1/auth/audit/export",
    tag = "audit",
    security(("bearer_auth" = [])),
    params(AuditExportQuery),
    responses(
        (status = 200, description = "NDJSON stream of organization audit entries", content_type = "application/x-ndjson"),
        (status = 400, description = "Invalid filter, limit, or cursor", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.journal.view permission", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn export_audit(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    Query(params): Query<AuditExportQuery>,
) -> Result<Response, HttpAuthError> {
    enforce_rate_limit(
        &state,
        &format!("audit_export:{}:{}", user.tenant_id, user.person_id),
        RateLimitPolicy::audit_export_default(),
        Some(user.tenant_id),
        EXPORT_PATH,
        state.clock.now(),
    )
    .await?;
    let raw = RawFilters {
        place_id: params.place_id,
        subject_kind: params.subject_kind,
        subject_id: params.subject_id,
        actor_id: params.actor_id,
        on_behalf_of: params.on_behalf_of,
        target_id: params.target_id,
        action: params.action,
        since: params.since,
        until: params.until,
        cursor: params.cursor,
    };
    let scope = resolve_scope(&state, &user, raw.place_id).await?;
    if params.limit == Some(0) {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "limit must be at least 1",
        ));
    }
    let parsed = parse_filters(raw)?;
    let cap = params
        .limit
        .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    let first_limit = chunk_limit(cap);
    let mut query = AuditQuery {
        about: parsed.about,
        places: scope.places,
        include_placeless: scope.include_placeless,
        action: parsed.action,
        since: parsed.since,
        until: parsed.until,
        before: parsed.before,
        limit: first_limit,
    };

    let tenant_id = user.tenant_id;
    let first_page = state.audit.read_audit(tenant_id, query.clone()).await?;
    let fetched = first_page.len();
    let next_before = first_page.last().map(AuditRecord::cursor);
    let first_chunk = encode_ndjson(first_page)?;
    let done = fetched < usize::from(first_limit) || cap.is_some_and(|limit| fetched >= limit);

    let body = if done {
        Body::from(first_chunk)
    } else {
        query.before = next_before;
        let (tx, rx) = mpsc::channel(EXPORT_BUFFER_CHUNKS);
        let _ = tx.try_send(Ok(first_chunk));
        let audit = Arc::clone(&state.audit);
        tokio::spawn(async move {
            stream_remaining_chunks(audit, tenant_id, query, cap, fetched, tx).await;
        });
        Body::from_stream(ChunkStream(rx))
    };

    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"audit-log.ndjson\""),
    );
    Ok(response)
}

async fn stream_remaining_chunks(
    audit: Arc<oxi_auth_core::ports::DynAuditStore<'static>>,
    tenant_id: Uuid,
    mut query: AuditQuery,
    cap: Option<usize>,
    mut total_sent: usize,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    loop {
        let remaining = match cap {
            Some(limit) if total_sent >= limit => break,
            Some(limit) => Some(limit.saturating_sub(total_sent)),
            None => None,
        };
        let next_limit = chunk_limit(remaining);
        query.limit = next_limit;

        let page = match audit.read_audit(tenant_id, query.clone()).await {
            Ok(page) => page,
            Err(_) => {
                tracing::error!(
                    name: "store_unavailable",
                    target: "oxi_auth.request",
                    route_template = "/v1/auth/audit/export",
                    status_class = "5xx",
                    error_category = "database",
                    "audit export interrupted by store failure"
                );
                let _ = tx
                    .send(Err(std::io::Error::other("audit export interrupted")))
                    .await;
                break;
            }
        };

        let fetched = page.len();
        if fetched == 0 {
            break;
        }
        let next_before = page.last().map(AuditRecord::cursor);
        let chunk = match encode_ndjson(page) {
            Ok(chunk) => chunk,
            Err(_) => {
                tracing::error!(
                    name: "serialization_error",
                    target: "oxi_auth.request",
                    route_template = "/v1/auth/audit/export",
                    status_class = "5xx",
                    error_category = "internal",
                    "audit export failed to encode entries"
                );
                let _ = tx
                    .send(Err(std::io::Error::other("audit export encoding failed")))
                    .await;
                break;
            }
        };

        if tx.send(Ok(chunk)).await.is_err() {
            break;
        }
        total_sent = total_sent.saturating_add(fetched);
        if fetched < usize::from(next_limit) || cap.is_some_and(|limit| total_sent >= limit) {
            break;
        }
        query.before = next_before;
    }
}

/// Which places this person may see in the audit log, and whether placeless entries are included.
async fn resolve_scope(
    state: &AuthRouterState,
    user: &InteractiveUser,
    requested_place: Option<Uuid>,
) -> Result<VisibilityScope, HttpAuthError> {
    if let Some(place) = requested_place {
        let caller = AuthPrincipal::from_interactive(user.clone());
        require_access(state, &caller, auth::JOURNAL_VIEW, place).await?;
        return Ok(VisibilityScope {
            places: Some(vec![place]),
            include_placeless: false,
        });
    }

    let tenant_id = user.tenant_id;
    let now = state.clock.now();
    let stored = state.places.places_of(tenant_id).await?;
    let total_places = stored.len();
    let tree = PlaceTree::new(stored.into_iter().map(|place| place.row).collect())
        .map_err(|err| AuthError::Serialization(err.to_string()))?;
    let held = state
        .roles
        .rights_of(tenant_id, user.person_id, Vec::new(), now)
        .await?;
    let catalog = state.roles.catalog();
    let rights = held.rights(&catalog);
    let visible = rights.places_with(&tree, auth::JOURNAL_VIEW);

    if visible.is_empty() {
        let question = Question {
            permission: auth::JOURNAL_VIEW,
            place: tenant_id,
            confirmation: Confirmation::Absent,
        };
        if let Access::Denied(denial) = rights.check(&tree, question) {
            let actor = AuditActor::Person {
                person: user.person_id,
            };
            let session = Uuid::parse_str(&user.sid).ok();
            let entry = AuditEntry::right_refused(
                tenant_id,
                actor,
                auth::JOURNAL_VIEW,
                tenant_id,
                &denial,
                held.at,
            )
            .in_session(session);
            state.audit.record_refusal(entry);
            return Err(HttpAuthError::from(AuthError::Denied(denial)));
        }
        return Err(HttpAuthError::from(AuthError::AccessDenied(
            "permission missing".to_owned(),
        )));
    }

    let has_root = visible.binary_search(&tenant_id).is_ok();
    if has_root && visible.len() == total_places {
        Ok(VisibilityScope {
            places: None,
            include_placeless: false,
        })
    } else if has_root {
        Ok(VisibilityScope {
            places: Some(visible),
            include_placeless: true,
        })
    } else {
        Ok(VisibilityScope {
            places: Some(visible),
            include_placeless: false,
        })
    }
}

fn parse_filters(raw: RawFilters) -> Result<ParsedFilters, HttpAuthError> {
    let subject = match (raw.subject_kind, raw.subject_id) {
        (Some(kind), Some(id)) => Some(AuditSubject::new(&kind, &id).map_err(bad_audit)?),
        (None, None) => None,
        _ => {
            return Err(HttpAuthError::bad_request(
                "invalid_request",
                "subject_kind and subject_id come together",
            ));
        }
    };

    let mut chosen = Vec::with_capacity(4);
    if let Some(subject) = subject {
        chosen.push(AuditAbout::Subject(subject));
    }
    if let Some(actor_id) = raw.actor_id {
        chosen.push(AuditAbout::DoneBy(actor_id));
    }
    if let Some(on_behalf_of) = raw.on_behalf_of {
        chosen.push(AuditAbout::DoneFor(on_behalf_of));
    }
    if let Some(target_id) = raw.target_id {
        chosen.push(AuditAbout::DoneTo(target_id));
    }
    if chosen.len() > 1 {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "choose at most one of subject, actor_id, on_behalf_of, or target_id",
        ));
    }
    let about = chosen.into_iter().next().unwrap_or(AuditAbout::Everything);

    let action = raw
        .action
        .as_deref()
        .map(ActionCode::parse)
        .transpose()
        .map_err(bad_audit)?;

    if raw.since.is_some_and(|at| !is_valid_audit_timestamp(at))
        || raw.until.is_some_and(|at| !is_valid_audit_timestamp(at))
    {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "timestamp must be between 0001-01-01T00:00:00Z and 9999-12-31T23:59:59.999999Z",
        ));
    }

    if let (Some(since), Some(until)) = (raw.since, raw.until)
        && since > until
    {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "since must not be after until",
        ));
    }

    let before = raw
        .cursor
        .as_deref()
        .map(AuditCursor::decode)
        .transpose()
        .map_err(bad_audit)?;

    Ok(ParsedFilters {
        about,
        action,
        since: raw.since,
        until: raw.until,
        before,
    })
}

fn chunk_limit(remaining: Option<usize>) -> u16 {
    match remaining {
        Some(left) => u16::try_from(left.min(usize::from(LONGEST_PAGE))).unwrap_or(LONGEST_PAGE),
        None => LONGEST_PAGE,
    }
}

fn encode_ndjson(records: Vec<AuditRecord>) -> Result<Bytes, AuthError> {
    let mut out = Vec::with_capacity(records.len().saturating_mul(256));
    for record in records {
        let view = AuditEntryView::from(record);
        let line = serde_json::to_string(&view)
            .map_err(|err| AuthError::Serialization(err.to_string()))?;
        if line.contains(['\u{0085}', '\u{2028}', '\u{2029}']) {
            for ch in line.chars() {
                match ch {
                    '\u{0085}' => out.extend_from_slice(br"\u0085"),
                    '\u{2028}' => out.extend_from_slice(br"\u2028"),
                    '\u{2029}' => out.extend_from_slice(br"\u2029"),
                    _ => {
                        let mut buf = [0_u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
        } else {
            out.extend_from_slice(line.as_bytes());
        }
        out.push(b'\n');
    }
    Ok(Bytes::from(out))
}

fn bad_audit(err: AuditError) -> HttpAuthError {
    HttpAuthError::bad_request("invalid_request", err.to_string())
}

struct ChunkStream(mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl Stream for ChunkStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}
