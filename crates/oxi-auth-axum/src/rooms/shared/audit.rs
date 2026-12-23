//! The audit log of the organization, as the rooms write it.

use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditOutcome, AuditResult, AuthAuditAction,
    AuthAuditEvent, Detail,
};
use oxi_auth_core::ports::AuditStore;
use uuid::Uuid;

use crate::state::AuthRouterState;

/// Record a protected project-local audit event in PG. The technical journal hears of it only when
/// the record is lost, and then without anything about the person.
pub(crate) async fn record_audit_and_telemetry(
    state: &AuthRouterState,
    event: AuthAuditEvent,
    route_template: &'static str,
    status_class: &'static str,
) {
    record_audit_entry(state, entry(event), route_template, status_class).await;
}

/// Record a prepared [`AuditEntry`] in PG, logging only a scrubbed technical error if persistence fails.
pub(crate) async fn record_audit_entry(
    state: &AuthRouterState,
    entry: AuditEntry,
    route_template: &'static str,
    status_class: &'static str,
) {
    if state.audit.record(entry).await.is_err() {
        tracing::error!(
            name: "audit_write_failed",
            target: "oxi_auth.request",
            route_template,
            status_class,
            error_category = "database",
            "an action of a user is missing in the audit log"
        );
    }
}

/// Record a refusal through the bounded refusal queue so a flood of 4xx requests cannot saturate
/// PostgreSQL's `audit_log`.
pub(crate) fn record_refusal(state: &AuthRouterState, event: AuthAuditEvent) {
    state.audit.record_refusal(entry(event));
}

/// The number of a session, as the log keeps it.
pub(crate) fn session_number(sid: &str) -> Option<Uuid> {
    Uuid::parse_str(sid).ok()
}

/// The one place where an event of a room becomes an entry. The rooms still name an outcome and
/// free pairs; a value that is not a code does not get through.
fn entry(event: AuthAuditEvent) -> AuditEntry {
    let result = match event.outcome {
        AuditOutcome::Success => AuditResult::Done,
        AuditOutcome::Failure => AuditResult::Failed,
        AuditOutcome::Denied => AuditResult::Refused,
        AuditOutcome::SecurityAlert => AuditResult::Alert,
    };
    // Whoever fails to sign in has not proved to be that person. It was done to them.
    let (actor, target) = match event.actor_person_id {
        Some(person) if is_attempt_to_enter(event.action) => (AuditActor::Anonymous, Some(person)),
        Some(person) => (AuditActor::Person { person }, None),
        None => (AuditActor::Anonymous, None),
    };
    let session = event.session_id.as_deref().and_then(session_number);
    let code = |text: &str| AuditCode::try_from(text).unwrap_or_else(|_| AuditCode::unreadable());
    let mut entry = AuditEntry::new(
        event.tenant_id,
        ActionCode::from(event.action),
        result,
        actor,
        event.timestamp,
    )
    .in_session(session);
    entry.id = event.event_id;
    entry.target = target;
    if let Some(reason) = &event.error_code {
        entry = entry.because(code(reason));
    }
    for (name, value) in &event.metadata {
        // A detail that does not fit is left out: the entry itself matters more.
        let fuller = entry
            .clone()
            .with_detail(code(name), Detail::Code(code(value)));
        entry = fuller.unwrap_or(entry);
    }
    entry
}

/// The rooms name the person whose account it is about, not the one who did it.
const fn is_attempt_to_enter(action: AuthAuditAction) -> bool {
    matches!(
        action,
        AuthAuditAction::LoginFailed
            | AuthAuditAction::TotpFailed
            | AuthAuditAction::ScreenPinFailed
            | AuthAuditAction::RateLimited
            | AuthAuditAction::MfaLockedOut
            | AuthAuditAction::UnknownDevicesClosed
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn event() -> AuthAuditEvent {
        AuthAuditEvent::new(
            Uuid::from_u128(1),
            AuthAuditAction::OAuthCallbackFailed,
            AuditOutcome::Denied,
            Utc::now(),
        )
    }

    #[test]
    fn an_event_of_a_room_keeps_its_meaning() {
        let session = Uuid::from_u128(3);
        let event = event()
            .with_actor(Uuid::from_u128(2))
            .with_session(session.to_string())
            .with_error_code("oauth_failed")
            .with_metadata("provider_id", "apple");
        let (id, at) = (event.event_id, event.timestamp);
        let entry = entry(event);
        assert_eq!(entry.id, id);
        assert!((at - entry.at()).num_microseconds() == Some(0));
        assert_eq!(entry.action.as_str(), "auth.oauth_callback_failed");
        assert_eq!(entry.result, AuditResult::Refused);
        let person = Uuid::from_u128(2);
        assert_eq!(entry.actor, AuditActor::Person { person });
        assert_eq!(entry.session, Some(session));
        assert_eq!(
            entry.reason.as_ref().map(AuditCode::as_str),
            Some("oauth_failed")
        );
        assert_eq!(entry.details_json()["provider_id"], "apple");
    }

    #[test]
    fn a_failed_sign_in_is_not_the_deed_of_the_person() {
        let person = Uuid::from_u128(2);
        let written = |action| {
            let event = AuthAuditEvent::new(
                Uuid::from_u128(1),
                action,
                AuditOutcome::Failure,
                Utc::now(),
            );
            let entry = entry(event.with_actor(person));
            (entry.actor, entry.target)
        };
        assert_eq!(
            written(AuthAuditAction::LoginFailed),
            (AuditActor::Anonymous, Some(person))
        );
        assert_eq!(
            written(AuthAuditAction::SessionRevoked),
            (AuditActor::Person { person }, None)
        );
    }

    #[test]
    fn a_text_or_an_address_does_not_get_through() {
        let written = entry(
            event()
                .with_error_code("Marker was here")
                .with_metadata("reason", "marker@auth.test is private")
                .with_metadata("Marker Field", "x"),
        );
        assert_eq!(written.reason, Some(AuditCode::unreadable()));
        assert_eq!(written.actor, AuditActor::Anonymous);
        let details = written.details_json().to_string();
        assert!(!details.to_lowercase().contains("marker"), "{details}");
        assert_eq!(written.details_json()["reason"], "unreadable");
    }
}
