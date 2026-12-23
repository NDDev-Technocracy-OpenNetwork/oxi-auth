//! Second factor: MFA completion, TOTP, and recovery codes.

use std::sync::Arc;

use axum::Router;
use axum::routing::post;

use crate::state::AuthRouterState;

pub(crate) mod complete;
pub(crate) mod totp;

use complete::{MFA_EMAIL_START_PATH, mfa_complete, mfa_email_start};
use totp::{totp_confirm, totp_enroll, totp_recovery, totp_verify};

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(MFA_EMAIL_START_PATH, post(mfa_email_start))
        .route("/v1/auth/mfa/complete", post(mfa_complete))
        .route("/v1/auth/totp/enroll", post(totp_enroll))
        .route("/v1/auth/totp/confirm", post(totp_confirm))
        .route("/v1/auth/totp/verify", post(totp_verify))
        .route("/v1/auth/totp/recovery", post(totp_recovery))
}
