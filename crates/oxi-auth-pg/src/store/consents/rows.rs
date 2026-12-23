//! Reading rows of documents and consents.

use oxi_auth_core::consent::{Code, DocumentKey, Statement, TextDigest};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::db::map_pg_err;

pub(super) fn get<'r, T>(row: &'r PgRow, column: &str) -> AuthResult<T>
where
    T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(column).map_err(map_pg_err)
}

/// A checked word: what no longer passes the check is an error, not a guess.
pub(super) fn word<T>(row: &PgRow, column: &str) -> AuthResult<T>
where
    T: TryFrom<String>,
    T::Error: std::fmt::Display,
{
    T::try_from(get::<String>(row, column)?).map_err(broken)
}

pub(super) fn digest(row: &PgRow) -> AuthResult<Option<TextDigest>> {
    let bytes: Option<Vec<u8>> = get(row, "digest")?;
    bytes
        .map(|bytes| {
            let bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| broken("a digest of another length"))?;
            Ok(TextDigest::from_bytes(bytes))
        })
        .transpose()
}

pub(super) fn document_key(row: &PgRow) -> AuthResult<DocumentKey> {
    Ok(DocumentKey {
        organization: get(row, "tenant_id")?,
        code: word::<Code>(row, "code")?,
    })
}

/// `None` is a withdrawal.
pub(super) fn statement(row: &PgRow) -> AuthResult<Option<Statement>> {
    let Some(version) = get::<Option<i64>>(row, "version")? else {
        return Ok(None);
    };
    Ok(Some(Statement::Accepted {
        version,
        language: word(row, "language")?,
        digest: digest(row)?.ok_or_else(|| broken("a consent without a digest"))?,
        lasts_until: get(row, "lasts_until")?,
    }))
}

pub(super) fn broken(why: impl std::fmt::Display) -> AuthError {
    AuthError::Serialization(format!("stored consent: {why}"))
}
