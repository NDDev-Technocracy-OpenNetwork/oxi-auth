//! Failures of requests in the technical journal.
//!
//! Every event of this module has a constant name, described in `docs/events.md`. `tracing` takes
//! the name at compile time, so no data of a person can get into it, and the strict journal of the
//! KZ and RU profiles may show it.

use crate::telemetry::{TraceContextHeaders, validate_route_template};
use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;

/// Code of the [`crate::HttpAuthError`] a response was made from.
#[derive(Clone, Copy)]
pub(crate) struct ErrorCode(pub(crate) &'static str);

/// One place for all rooms. Only failures of the service and of its configuration are written:
/// what a person did wrong belongs to the audit log and would flood this journal while somebody
/// guesses passwords.
pub(crate) async fn journal_failures(req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .and_then(|path| validate_route_template(path.as_str()));
    let trace_id = req
        .extensions()
        .get::<TraceContextHeaders>()
        .map(|trace| trace.trace_id.clone());
    let response = next.run(req).await;
    let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
    let status = response.status();
    if status.is_server_error() || code.is_some_and(is_configuration_error) {
        let status_class = if status.is_server_error() {
            "5xx"
        } else {
            "4xx"
        };
        failure(
            code.unwrap_or_default(),
            route.as_deref(),
            status_class,
            trace_id.as_deref(),
        );
    }
    response
}

/// Configuration errors that may be answered with 4xx, while only the operator can fix them.
fn is_configuration_error(code: &str) -> bool {
    matches!(
        code,
        "invalid_config" | "invalid_totp_config" | "key_rotation_mismatch"
    )
}

macro_rules! failures {
    ($(name: $name:literal, $category:literal;)*) => {
        fn failure(code: &str, route: Option<&str>, status_class: &str, trace_id: Option<&str>) {
            match code {
                $($name => tracing::error!(
                    name: $name,
                    target: "oxi_auth.request",
                    route_template = route,
                    status_class,
                    error_category = $category,
                    trace_id,
                    "request failed: {}", $name
                ),)*
                _ => tracing::error!(
                    name: "request_failed",
                    target: "oxi_auth.request",
                    route_template = route,
                    status_class,
                    error_category = "internal",
                    trace_id,
                    "request failed: {code}"
                ),
            }
        }
    };
}

failures! {
    name: "store_unavailable", "database";
    name: "busy", "database";
    name: "no_signing_key", "config";
    name: "oauth_upstream_error", "upstream";
    name: "merge_rule_failed", "upstream";
    name: "password_hash_failed", "internal";
    name: "password_queue_full", "timeout";
    name: "password_check_unavailable", "config";
    name: "serialization_error", "internal";
    name: "sealing_error", "internal";
    name: "invalid_config", "config";
    name: "invalid_totp_config", "config";
    name: "key_rotation_mismatch", "config";
    name: "erasure_replay_stopped", "internal";
}
