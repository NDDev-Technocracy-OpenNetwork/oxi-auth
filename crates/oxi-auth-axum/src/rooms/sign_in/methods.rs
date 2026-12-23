//! Public sign-in methods configured for this router: `GET /v1/auth/sign-in/methods`.
//!
//! Returns only what the project configured in `SignInRules` (plus configured provider IDs when
//! external sign-in is enabled). Never reads any account data and never varies by email.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use oxi_auth_core::dto::SignInMethodsResponse;
use oxi_auth_core::sign_in::FirstStep;

use crate::state::AuthRouterState;

pub(super) const PATH: &str = "/v1/auth/sign-in/methods";

#[utoipa::path(
    get,
    path = "/v1/auth/sign-in/methods",
    tag = "sign_in",
    responses(
        (status = 200, description = "Public sign-in methods configured for this router", body = SignInMethodsResponse),
    )
)]
pub(crate) async fn sign_in_methods(
    State(state): State<Arc<AuthRouterState>>,
) -> Json<SignInMethodsResponse> {
    let rules = &state.sign_in_rules;
    let external_on = rules.is_open(FirstStep::External);
    let oauth_providers = if external_on {
        state.oauth_providers.keys().cloned().collect()
    } else {
        Vec::new()
    };
    let telegram_bots = if external_on {
        state.telegram_bots.keys().cloned().collect()
    } else {
        Vec::new()
    };
    Json(SignInMethodsResponse {
        ways: rules.ways.clone(),
        addresses: rules.addresses.clone(),
        remember_days: rules.remember_days,
        remember_by_default: rules.remember_by_default,
        oauth_providers,
        telegram_bots,
    })
}
