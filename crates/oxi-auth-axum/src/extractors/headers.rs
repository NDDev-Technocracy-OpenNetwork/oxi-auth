//! Header, cookie, and bucket names.

/// Header used by multi-tenant callers to confirm target tenant scope (never overrides verified principal).
pub const TENANT_HEADER: &str = "x-tenant-id";

/// Cryptographically verified BFF HMAC-SHA256 sender-binding assertion header.
pub const BFF_PROOF_HEADER: &str = "x-oxi-bff-proof";

/// Forbidden legacy self-asserted sender-proof header (always rejected).
pub(crate) const LEGACY_UNSAFE_SENDER_HEADER: &str = "x-oxi-sender-proof";

/// Host-only HttpOnly SameSite=Lax cookie binding OAuth start -> callback to the same browser.
pub const OAUTH_BROWSER_BINDING_COOKIE: &str = "__Host-oxi_oauth_bind";

/// Host-only HttpOnly SameSite=Strict cookie with the mark of a device the person has used.
pub const DEVICE_COOKIE: &str = "__Host-oxi_device";

/// The same mark for applications without cookies.
pub const DEVICE_HEADER: &str = "x-oxi-device";

/// Host-only HttpOnly SameSite=Strict cookie carrying the token of a revocable trusted computer.
pub const TRUSTED_COMPUTER_COOKIE: &str = "__Host-oxi_computer";

/// Header carrying the token of a revocable trusted computer for non-browser clients.
pub const TRUSTED_COMPUTER_HEADER: &str = "x-oxi-computer";

/// Header carrying an optional anti-bot or human challenge token evaluated by [`ChallengeGate`].
///
/// [`ChallengeGate`]: oxi_auth_core::ports::ChallengeGate
pub const CHALLENGE_HEADER: &str = "x-auth-challenge";

/// Header carrying an RFC 9449 DPoP proof JWT when `DpopMode` is `Optional` or `Required`.
pub const DPOP_HEADER: &str = "dpop";

/// Conservative rate-limit bucket label when peer socket info is absent.
pub(crate) const UNKNOWN_PEER_BUCKET: &str = "unknown_peer";
