/**
 * Stable machine-readable server error codes returned by `oxi-auth` HTTP endpoints
 * (OpenAPI 3.1 refusals).
 *
 * No end-user prose is embedded here: consuming projects map these codes to
 * localized copy in their own design system via `AuthMessages`.
 */
export const AUTH_SERVER_ERROR_CODES = [
  "access_denied",
  "account_inactive",
  "actor_inactive",
  "address_not_proved",
  "address_proof_required",
  "address_unknown",
  "addresses_by_employee_only",
  "administrator_needed",
  "agent_unavailable",
  "already_erased",
  "already_undone",
  "browser_is_not_an_app",
  "busy",
  "chain_differs",
  "challenge_required",
  "command_conflict",
  "confirmation_needed",
  "conflict",
  "consent_clock_behind",
  "consent_no_such_text",
  "consent_no_such_version",
  "consent_nothing_pending",
  "consent_outdated_version",
  "consent_own_representative",
  "consent_pending_term",
  "consent_representation_ended",
  "consent_representative_without_account",
  "consent_request_taken",
  "consent_too_many_pending",
  "consent_withdrawal_not_now",
  "contact_control_character",
  "contact_email_domain_invalid",
  "contact_email_missing_at",
  "contact_email_name_invalid",
  "contact_email_name_not_latin",
  "contact_email_name_quoted",
  "contact_empty",
  "contact_phone_character",
  "contact_phone_country_code",
  "contact_phone_extension",
  "contact_phone_letters",
  "contact_phone_not_assigned",
  "contact_phone_too_long",
  "contact_phone_too_short",
  "contact_phone_wrong_length",
  "contact_stored_key_malformed",
  "contact_stored_key_outdated",
  "contact_taken",
  "contact_too_long",
  "contact_unknown_country",
  "cross_site_request",
  "csrf_validation_failed",
  "delegation_inactive",
  "delegation_not_found",
  "delegation_required",
  "deny_only_at_root",
  "device_confirmation_required",
  "different_people",
  "email_otp_not_mfa",
  "entrance_not_allowed",
  "erasure_already_requested",
  "erasure_another_restore",
  "erasure_date_not_allowed",
  "erasure_grace_beyond_term",
  "erasure_holds_not_confirmed",
  "erasure_joined",
  "erasure_no_such_hold",
  "erasure_not_finished",
  "erasure_not_sent",
  "erasure_not_waiting",
  "erasure_numbers_missing",
  "erasure_over",
  "erasure_own_hold",
  "erasure_replay_stopped",
  "erasure_return_before_request",
  "erasure_step_not_ready",
  "erasure_too_late",
  "erasure_waiting",
  "exceeds",
  "existing_account",
  "identity_already_linked",
  "insufficient_scope",
  "interactive_principal_required",
  "internal",
  "invalid_api_key",
  "invalid_claims",
  "invalid_config",
  "invalid_cookie",
  "invalid_credentials",
  "invalid_dpop_proof",
  "invalid_email_otp",
  "invalid_header",
  "invalid_key",
  "invalid_mfa_challenge",
  "invalid_name",
  "invalid_network",
  "invalid_oauth_state",
  "invalid_password_input",
  "invalid_questions",
  "invalid_recovery_code",
  "invalid_recovery_token",
  "invalid_request",
  "invalid_session",
  "invalid_tenant_header",
  "invalid_token",
  "invalid_totp_code",
  "invalid_totp_config",
  "key_not_changed",
  "key_rotation_mismatch",
  "keys_unavailable",
  "last_auth_method_guard",
  "last_owner",
  "last_owner_guard",
  "legal_hold_active",
  "locks_out_author",
  "membership_required",
  "merge_rule_failed",
  "missing_credentials",
  "missing_mfa_factor",
  "missing_subject_token",
  "mixed_credentials_rejected",
  "name_unknown",
  "network_bits_after_mask",
  "network_too_wide",
  "no_confirmation_address",
  "no_signing_key",
  "not_for_agents",
  "not_found",
  "not_from_trusted_place",
  "not_possible",
  "nothing_delegated",
  "oauth_error",
  "oauth_link_mismatch",
  "oauth_upstream_error",
  "oauth_verification_failed",
  "only_owner",
  "own_rights",
  "own_role",
  "owner_has_deny",
  "owner_only_at_root",
  "owner_role_has_no_list",
  "owner_with_deny",
  "passkey_error",
  "password_breached",
  "password_check_unavailable",
  "password_hash_failed",
  "password_policy_violation",
  "password_queue_full",
  "password_too_simple_digits",
  "password_too_simple_identifier",
  "password_too_simple_keyboard",
  "password_too_simple_repetition",
  "password_too_simple_sequence",
  "password_too_simple_word",
  "pending_factor_expired",
  "permission_missing",
  "pkce_violation",
  "place_closed",
  "place_under_itself",
  "plan_outdated",
  "proof_needed",
  "purpose_not_allowed",
  "rate_limited",
  "recovery_pending",
  "refused_by_rule",
  "rights_missing",
  "root_does_not_move",
  "screen_pin_not_set",
  "screen_pin_paused",
  "screen_pin_refused",
  "screen_pin_warning",
  "sealing_error",
  "second_factor_locked",
  "serialization_error",
  "service_required",
  "session_locked",
  "session_not_locked",
  "session_revoked",
  "stale_parent",
  "step_up_required",
  "store_unavailable",
  "subject_refused",
  "swap_or_strengthen_sign_in",
  "takes_part_elsewhere",
  "telegram_auth_failed",
  "telegram_replay_detected",
  "tenant_isolation_violation",
  "term_in_past",
  "token_refused",
  "too_large",
  "too_many_wearers",
  "totp_replay_detected",
  "undo_expired",
  "undo_later_merge_first",
  "unknown_permissions",
  "unknown_site",
  "update_needed",
  "way_turned_off",
  "weak_password_hash",
  "wrong_screen_pin",
] as const;

export type AuthServerErrorCode = (typeof AUTH_SERVER_ERROR_CODES)[number];

export const AUTH_CLIENT_ERROR_CODES = ["network_error", "aborted", "unexpected_response"] as const;

export type AuthClientErrorCode = (typeof AUTH_CLIENT_ERROR_CODES)[number];

export const AUTH_KNOWN_ERROR_CODES = [
  ...AUTH_SERVER_ERROR_CODES,
  ...AUTH_CLIENT_ERROR_CODES,
] as const;

export type AuthKnownErrorCode = (typeof AUTH_KNOWN_ERROR_CODES)[number];

/**
 * Known server or client error code, while preserving forward-compatibility with
 * future error codes introduced by newer server releases.
 */
export type AuthErrorCode = AuthKnownErrorCode | (string & {});

export function isScreenPinAttemptsCode(code: string): boolean {
  return (
    code === "wrong_screen_pin" || code === "screen_pin_warning" || code === "screen_pin_paused"
  );
}

/**
 * Plain serializable error descriptor stored inside headless state machines.
 * Contains no localized or user-facing sentences.
 */
export interface AuthFlowError {
  readonly code: AuthErrorCode;
  readonly status: number;
  readonly retryAfterSecs?: number;
  readonly attemptsLeft?: number;
}

export interface AuthApiErrorInit {
  readonly code: AuthErrorCode;
  readonly status: number;
  readonly retryAfterSecs?: number;
  readonly attemptsLeft?: number;
}

/**
 * Structured error thrown by `AuthClient` for non-2xx HTTP answers and network errors.
 * `Error.message` intentionally carries only the stable machine code.
 */
export class AuthApiError extends Error {
  readonly code: AuthErrorCode;
  readonly status: number;
  readonly retryAfterSecs: number | undefined;
  readonly attemptsLeft: number | undefined;

  constructor(init: AuthApiErrorInit) {
    super(init.code);
    this.name = "AuthApiError";
    this.code = init.code;
    this.status = init.status;
    this.retryAfterSecs = init.retryAfterSecs;
    this.attemptsLeft = init.attemptsLeft;
  }

  toFlowError(): AuthFlowError {
    const out: {
      code: AuthErrorCode;
      status: number;
      retryAfterSecs?: number;
      attemptsLeft?: number;
    } = {
      code: this.code,
      status: this.status,
    };
    if (this.retryAfterSecs !== undefined) {
      out.retryAfterSecs = this.retryAfterSecs;
    }
    if (this.attemptsLeft !== undefined) {
      out.attemptsLeft = this.attemptsLeft;
    }
    return out;
  }

  isRateLimited(): boolean {
    return this.status === 429 || this.code === "rate_limited";
  }

  isStepUpRequired(): boolean {
    return this.status === 403 && this.code === "step_up_required";
  }

  isRecoveryPending(): boolean {
    return this.status === 403 && this.code === "recovery_pending";
  }

  isAddressProofRequired(): boolean {
    return this.status === 401 && this.code === "address_not_proved";
  }

  isSecondFactorLocked(): boolean {
    return this.status === 403 && this.code === "second_factor_locked";
  }

  isSessionLocked(): boolean {
    return this.status === 423 || this.code === "session_locked";
  }

  isSessionNotLocked(): boolean {
    return this.status === 409 && this.code === "session_not_locked";
  }

  isNotFromTrustedPlace(): boolean {
    return this.status === 403 && this.code === "not_from_trusted_place";
  }

  isWayTurnedOff(): boolean {
    return this.status === 403 && this.code === "way_turned_off";
  }

  isExistingAccount(): boolean {
    return this.status === 409 && this.code === "existing_account";
  }

  isWrongScreenPin(): boolean {
    return this.code === "wrong_screen_pin";
  }

  isScreenPinWarning(): boolean {
    return this.code === "screen_pin_warning";
  }

  isScreenPinPaused(): boolean {
    return this.code === "screen_pin_paused";
  }

  isScreenPinFailure(): boolean {
    return isScreenPinAttemptsCode(this.code);
  }
}

export function toAuthFlowError(err: unknown): AuthFlowError {
  if (err instanceof AuthApiError) {
    return err.toFlowError();
  }
  if (err instanceof DOMException && err.name === "AbortError") {
    return { code: "aborted", status: 0 };
  }
  return { code: "network_error", status: 0 };
}

/**
 * Parse an HTTP `Retry-After` header (delta-seconds or HTTP-date) into non-negative seconds.
 */
export function parseRetryAfter(
  headerValue: string | null,
  nowMs: number = Date.now(),
): number | undefined {
  if (headerValue === null) {
    return undefined;
  }
  const trimmed = headerValue.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (/^\d+$/.test(trimmed)) {
    const secs = Number.parseInt(trimmed, 10);
    return Number.isFinite(secs) && secs >= 0 ? secs : undefined;
  }
  const timestamp = Date.parse(trimmed);
  if (Number.isNaN(timestamp)) {
    return undefined;
  }
  const diffSecs = Math.ceil((timestamp - nowMs) / 1000);
  return Math.max(0, diffSecs);
}

/**
 * Extract numeric `attempts_left` from a `wrong_screen_pin`, `screen_pin_warning`,
 * or `screen_pin_paused` response body when present.
 */
export function parseAttemptsLeft(body: Readonly<Record<string, unknown>>): number | undefined {
  const direct = body.attempts_left;
  if (typeof direct === "number" && Number.isInteger(direct) && direct >= 0) {
    return direct;
  }
  const message = body.message;
  if (typeof message === "string") {
    const labelled = /attempts_left\s*[:=]\s*(\d+)|attempts\s+left\s*:\s*(\d+)/i.exec(message);
    const labelledGroup = labelled?.[1] ?? labelled?.[2];
    if (labelledGroup !== undefined) {
      const parsed = Number.parseInt(labelledGroup, 10);
      if (Number.isInteger(parsed) && parsed >= 0) {
        return parsed;
      }
    }
    const text = message.trimEnd();
    let start = text.length;
    while (start > 0) {
      const digit = text.charCodeAt(start - 1);
      if (digit < 48 || digit > 57) {
        break;
      }
      start--;
    }
    if (start < text.length) {
      const parsed = Number.parseInt(text.slice(start), 10);
      if (Number.isInteger(parsed) && parsed >= 0) {
        return parsed;
      }
    }
  }
  return undefined;
}
