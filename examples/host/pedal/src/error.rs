//! Errors of the rental and what a client sees of them.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use oxi_auth_axum::HttpAuthError;
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::ContactError;

#[derive(Debug, thiserror::Error)]
pub enum RentalError {
    /// The module has already chosen a status, a code, and a harmless text.
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    HttpAuth(#[from] HttpAuthError),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
}

impl IntoResponse for RentalError {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(err) => HttpAuthError::from(err).into_response(),
            Self::HttpAuth(err) => err.into_response(),
            Self::Database(_) | Self::Migration(_) => {
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

impl From<ContactError> for RentalError {
    fn from(reason: ContactError) -> Self {
        Self::Auth(reason.into())
    }
}
