//! Shared validation for human-readable single-line labels, names, and reasons.
//!
//! Rejects NUL bytes, ASCII/Unicode control characters (including CR, LF, TAB, NEL),
//! Unicode line/paragraph separators (`U+2028`, `U+2029`), and bidi control/override/isolate
//! characters (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and caps raw
//! byte length before trimming so huge whitespace-padded inputs cannot burn CPU or memory.
//!
//! Error messages name only the field and limit, never repeating the rejected input.

use crate::error::{AuthError, AuthResult};

/// Maximum Unicode scalar values for a person's display name.
pub const MAX_DISPLAY_NAME_CHARS: usize = 200;
/// Maximum Unicode scalar values for an organization or place name.
pub const MAX_PLACE_NAME_CHARS: usize = 200;
/// Maximum Unicode scalar values for an organization or place kind.
pub const MAX_PLACE_KIND_CHARS: usize = 64;
/// Maximum Unicode scalar values for an agent name (matches the PostgreSQL column constraint).
pub const MAX_AGENT_NAME_CHARS: usize = 100;
/// Maximum Unicode scalar values for a role name.
pub const MAX_ROLE_NAME_CHARS: usize = 100;
/// Maximum Unicode scalar values for an optional administrative reason (e.g. personal permission).
pub const MAX_REASON_CHARS: usize = 300;
/// Maximum Unicode scalar values for a TOTP issuer label.
pub const MAX_TOTP_ISSUER_CHARS: usize = 128;
/// Maximum Unicode scalar values for a TOTP account label (accommodates a full 254-byte email).
pub const MAX_TOTP_ACCOUNT_CHARS: usize = 256;
/// Maximum Unicode scalar values for a passkey device label.
pub const MAX_PASSKEY_LABEL_CHARS: usize = 128;
/// Maximum Unicode scalar values for a session device name (matches the PostgreSQL CHECK constraint).
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// Characters that must never appear in single-line names, labels, or reasons:
/// NUL, C0/C1 controls (including CR, LF, TAB, DEL, NEL `U+0085`), Unicode line/paragraph
/// separators (`U+2028`, `U+2029`), and bidi control/override/isolate marks.
///
/// Joiners `U+200C` (ZWNJ) and `U+200D` (ZWJ) remain allowed because Persian, Arabic, and Indic
/// names rely on them.
pub const fn is_forbidden_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

const fn max_raw_bytes(max_chars: usize) -> usize {
    max_chars.saturating_mul(4).saturating_add(64)
}

/// Validate a required single-line human-readable field (`1..=max_chars` after trimming).
///
/// Raw byte length and forbidden characters are checked **before** trimming so leading/trailing
/// control characters, line breaks, or megabytes of whitespace padding are always rejected.
pub fn check_single_line<'a>(raw: &'a str, field: &str, max_chars: usize) -> AuthResult<&'a str> {
    let trimmed = check_optional_single_line(raw, field, max_chars)?;
    if trimmed.is_empty() {
        return Err(AuthError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    Ok(trimmed)
}

/// Validate an optional single-line human-readable field (`0..=max_chars` after trimming).
pub fn check_optional_single_line<'a>(
    raw: &'a str,
    field: &str,
    max_chars: usize,
) -> AuthResult<&'a str> {
    if raw.len() > max_raw_bytes(max_chars) {
        return Err(AuthError::InvalidConfig(format!(
            "{field} exceeds maximum length of {max_chars} characters"
        )));
    }
    if raw.chars().any(is_forbidden_text_char) {
        return Err(AuthError::InvalidConfig(format!(
            "{field} contains a control, line-break, or bidirectional override character"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.chars().count() > max_chars {
        return Err(AuthError::InvalidConfig(format!(
            "{field} exceeds maximum length of {max_chars} characters"
        )));
    }
    Ok(trimmed)
}
