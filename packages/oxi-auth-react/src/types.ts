/**
 * Wire DTO contracts matching `oxi-auth` HTTP routes across sign-in, second factor,
 * recovery, devices, contacts, members, invitations, rights/roles, record merges, and
 * privacy/erasure.
 */

export type ClientKind = "browser" | "app";

export type ContactKind = "email" | "phone";

export type PrincipalKind = "interactive" | "service" | "operator";

export type FirstStep = "email_code" | "phone_code" | "password" | "passkey" | "external" | "own";

export type SecondStepMethod = "totp" | "recovery_code" | "email_code" | "passkey" | "pwd";

export type MfaEnrollmentMethod = "password" | "totp" | "passkey";

export type EmailOtpPurpose =
  "address_validation" | "account_recovery" | "sign_in" | "second_step" | "device_confirmation";

export type PhoneCodePurpose = EmailOtpPurpose | "low_assurance_login";

export type OAuthProviderKind =
  "google" | "github" | "apple" | "telegram" | "generic_oidc" | (string & {});

export type TrustedPlaceRule = "either" | "both";

export type MembershipStatus = "absent" | "active" | "suspended" | "ended" | "unrecognized";

export type PersonStatus = "active" | "blocked" | "leaving" | "merged" | "erased" | "unrecognized";

export type MemberStatusFilter = "active" | "suspended" | "ended";

export type PermissionScope = "place" | "organization";

export type PermissionPerformer = "person" | "service" | "agent";

export type ConfirmationRule = "not_needed" | "person" | "person_or_delegation";

export type PersonalEffect = "add" | "deny";

export type DenialReasonCode =
  | "not_found"
  | "account_inactive"
  | "delegation_inactive"
  | "place_closed"
  | "permission_missing"
  | "step_up_required"
  | "not_for_performer"
  | "subject_refused"
  | (string & {});

export type ErasureJurisdiction = "gdpr_art17" | "kz_law_94v_art18" | "ru_fz152_art21";

export type KnownErasureStage = "can_come_back" | "being_erased" | "erased" | "came_back";

export type ErasureStage = KnownErasureStage | (string & {});

export interface SuggestedName {
  readonly given_name?: string;
  readonly family_name?: string;
}

/* -------------------------------------------------------------------------- */
/* Sign-in, Second Step, Own Name, Passkeys, External, Phone, Trusted Places  */
/* -------------------------------------------------------------------------- */

export interface SignInMethodsResponse {
  readonly ways: readonly FirstStep[];
  readonly addresses: readonly ContactKind[];
  readonly remember_days?: number;
  readonly remember_by_default: boolean;
  readonly oauth_providers: readonly string[];
  readonly telegram_bots: readonly string[];
}

export interface LoginRequest {
  readonly tenant_id: string;
  readonly identifier: string;
  readonly password: string;
  readonly client_id?: string;
  readonly client?: ClientKind;
  readonly issue_id_token?: boolean;
  readonly nonce?: string;
}

export interface LoginCodeRequest {
  readonly challenge_id: string;
  readonly code: string;
  readonly client?: ClientKind;
  readonly client_id?: string;
}

export interface LoginResponse {
  readonly access_token: string;
  readonly token_type: string;
  readonly expires_in_secs: number;
  readonly id_token_jwt?: string;
  readonly refresh_token?: string;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly place_id: string;
  readonly membership_id: string;
  readonly person_id: string;
  readonly password_change_advised?: boolean;
}

export interface MfaChallengeResponse {
  readonly mfa_required: true;
  readonly mfa_challenge_id: string;
  readonly methods: readonly (SecondStepMethod | (string & {}))[];
  readonly expires_in_secs: number;
  readonly tenant_id: string;
  readonly person_id: string;
  readonly password_change_advised?: boolean;
}

export interface MfaEnrollmentRequiredResponse {
  readonly mfa_enrollment_required: true;
  readonly enrollment_token: string;
  readonly token_type: string;
  readonly expires_in_secs: number;
  readonly allowed_methods: readonly (MfaEnrollmentMethod | (string & {}))[];
  readonly session_id: string;
  readonly tenant_id: string;
  readonly person_id: string;
  readonly password_change_advised?: boolean;
}

export type AuthStepOutcome =
  | { readonly kind: "authenticated"; readonly session: LoginResponse }
  | { readonly kind: "mfa_challenge"; readonly challenge: MfaChallengeResponse }
  | {
      readonly kind: "mfa_enrollment_required";
      readonly enrollment: MfaEnrollmentRequiredResponse;
    };

export interface OwnNameStartRequest {
  readonly tenant_id: string;
  readonly name: string;
  readonly language?: string | null;
}

export interface OwnNameStartResponse {
  readonly challenge_id: string;
  readonly expires_in_secs: number;
  readonly masked_email?: string;
}

export interface EmailOtpStartRequest {
  readonly tenant_id: string;
  readonly email?: string | null;
  readonly contact_id?: string | null;
  readonly purpose: EmailOtpPurpose;
  readonly language?: string | null;
}

export interface EmailOtpStartResponse {
  readonly challenge_id: string;
  readonly mfa_credit: boolean;
  readonly expires_in_secs: number;
}

export interface EmailOtpVerifyRequest {
  readonly challenge_id: string;
  readonly purpose: EmailOtpPurpose;
  readonly code: string;
}

export type RecentAddition =
  | {
      readonly kind: "contact";
      readonly contact_kind: ContactKind;
      readonly masked: string;
      readonly added_at: string;
    }
  | {
      readonly kind: "external_account";
      readonly provider: string;
      readonly added_at: string;
    }
  | {
      readonly kind: "passkey";
      readonly added_at: string;
    }
  | {
      readonly kind: "totp";
      readonly added_at: string;
    };

export interface EmailOtpVerifyResponse {
  readonly verified: boolean;
  readonly purpose: EmailOtpPurpose;
  readonly satisfies_mfa: boolean;
  readonly contact_id?: string;
  readonly address_proof?: string;
  readonly existing_account?: boolean;
  readonly recovery_token?: string;
  readonly recent_additions?: readonly RecentAddition[];
}

export interface PhoneCodeStartRequest {
  readonly tenant_id: string;
  readonly phone?: string;
  readonly contact_id?: string;
  readonly purpose?: PhoneCodePurpose;
  readonly language?: string | null;
}

export interface PhoneCodeStartResponse {
  readonly challenge_id: string;
  readonly mfa_credit: boolean;
  readonly expires_in_secs: number;
}

export interface PhoneCodeVerifyRequest {
  readonly challenge_id: string;
  readonly purpose?: PhoneCodePurpose;
  readonly code: string;
  readonly client_id?: string;
  readonly client?: ClientKind;
  readonly issue_id_token?: boolean;
  readonly nonce?: string;
}

export interface PhoneCodeVerifyResponse {
  readonly verified: boolean;
  readonly purpose: PhoneCodePurpose;
  readonly satisfies_mfa: boolean;
  readonly contact_id?: string;
  readonly address_proof?: string;
  readonly existing_account?: boolean;
  readonly recovery_token?: string;
  readonly recent_additions?: readonly RecentAddition[];
}

export interface MfaEmailStartRequest {
  readonly mfa_challenge_id: string;
  readonly language?: string | null;
}

export interface MfaEmailStartResponse {
  readonly email_challenge_id: string;
  readonly expires_in_secs: number;
}

export interface MfaCompleteRequest {
  readonly mfa_challenge_id: string;
  readonly code?: string;
  readonly recovery_code?: string;
  readonly password?: string;
  readonly email_challenge_id?: string;
  readonly email_code?: string;
}

export interface TotpEnrollResponse {
  readonly enrollment_id: string;
  readonly otpauth_uri: string;
  readonly secret_base32: string;
  readonly recovery_codes: readonly string[];
  readonly expires_at: string;
}

export interface TotpConfirmRequest {
  readonly enrollment_id: string;
  readonly code: string;
}

export interface TotpVerifyRequest {
  readonly code: string;
}

export interface TotpVerifyResponse {
  readonly verified: boolean;
  readonly accepted_step: number;
  readonly credential_version: number;
  readonly session?: LoginResponse;
}

export interface RecoveryCodeVerifyRequest {
  readonly recovery_code: string;
}

export interface RecoveryCodeVerifyResponse {
  readonly verified: boolean;
  readonly remaining_recovery_codes: number;
}

export interface PasskeyAuthStartRequest {
  readonly tenant_id: string;
  readonly identifier: string;
  readonly client?: ClientKind;
}

export interface PasskeyAuthStartResponse {
  readonly challenge_id: string;
  readonly options: Readonly<Record<string, unknown>>;
}

export interface PasskeyAuthFinishRequest {
  readonly challenge_id: string;
  readonly credential: Readonly<Record<string, unknown>>;
}

export interface PasskeyRegisterStartRequest {
  readonly username?: string;
  readonly display_name?: string;
}

export interface PasskeyRegisterStartResponse {
  readonly challenge_id: string;
  readonly options: Readonly<Record<string, unknown>>;
}

export interface PasskeyRegisterFinishRequest {
  readonly challenge_id: string;
  readonly label: string;
  readonly credential: Readonly<Record<string, unknown>>;
}

export interface PasskeyRegisterFinishResponse {
  readonly registered: boolean;
  readonly credential_id: string;
  readonly label: string;
  readonly backup_eligible: boolean;
  readonly backup_state: boolean;
  readonly created_at: string;
  readonly session?: LoginResponse;
}

export interface OAuthStartRequest {
  readonly tenant_id: string;
  readonly provider_id: string;
  readonly redirect_uri: string;
  readonly scopes: readonly string[];
  readonly link_current_user?: boolean;
  readonly invite_token?: string;
  readonly new_person?: boolean;
  readonly client?: ClientKind;
}

export interface OAuthStartResponse {
  readonly authorization_url: string;
  readonly state: string;
}

export interface OAuthCallbackRequest {
  readonly state: string;
  readonly code: string;
  readonly redirect_uri: string;
  readonly invite_token?: string;
}

export interface OAuthLinkResponse {
  readonly linked: true;
  readonly issuer: string;
  readonly subject: string;
  readonly person_id: string;
}

export interface OAuthLoginResponse extends LoginResponse {
  readonly suggested_name?: SuggestedName;
}

export type OAuthCallbackOutcome =
  | { readonly kind: "authenticated"; readonly session: OAuthLoginResponse }
  | { readonly kind: "mfa_challenge"; readonly challenge: MfaChallengeResponse }
  | {
      readonly kind: "mfa_enrollment_required";
      readonly enrollment: MfaEnrollmentRequiredResponse;
    }
  | { readonly kind: "linked"; readonly link: OAuthLinkResponse };

export interface TelegramAuthRequest {
  readonly tenant_id: string;
  readonly bot_id: string;
  readonly mini_app_init_data: string;
  readonly use_ed25519_third_party?: boolean;
  readonly invite_token?: string;
}

/* -------------------------------------------------------------------------- */
/* Trusted Places                                                             */
/* -------------------------------------------------------------------------- */

export interface TrustedNetworkResponse {
  readonly id: string;
  readonly cidr: string;
  readonly label: string;
  readonly created_at: string;
}

export interface TrustedComputerResponse {
  readonly id: string;
  readonly label: string;
  readonly created_at: string;
  readonly last_used_at?: string;
}

export interface TrustedPlacesResponse {
  readonly rule: TrustedPlaceRule;
  readonly project_networks: readonly string[];
  readonly networks: readonly TrustedNetworkResponse[];
  readonly computers: readonly TrustedComputerResponse[];
}

export interface AddTrustedNetworkRequest {
  readonly cidr: string;
  readonly label?: string;
}

export interface RegisterTrustedComputerRequest {
  readonly label: string;
}

export interface TrustedComputerIssuedResponse {
  readonly id: string;
  readonly label: string;
  readonly created_at: string;
  readonly token: string;
}

export interface SetOnlyFromTrustedRequest {
  readonly only_from_trusted: boolean;
}

/* -------------------------------------------------------------------------- */
/* Recovery, Contacts, Sessions, Screen PIN, Account Sign-In Methods          */
/* -------------------------------------------------------------------------- */

export interface RecoveryPasswordRequest {
  readonly recovery_token: string;
  readonly new_password: string;
  readonly remove_recent?: boolean;
}

export interface AddContactRequest {
  readonly email: string;
}

export interface ContactResponse {
  readonly id: string;
  readonly kind: ContactKind;
  readonly value: string;
  readonly in_full: boolean;
  readonly proved: boolean;
  readonly primary: boolean;
  readonly leaves_at?: string;
}

export interface RemovalScheduledResponse {
  readonly leaves_at: string;
}

export type RemovalResult =
  { readonly status: "removed" } | { readonly status: "scheduled"; readonly leavesAt: string };

export interface RefreshRequest {
  readonly refresh_token?: string;
  readonly issue_id_token?: boolean;
}

export interface RefreshResponse {
  readonly access_token: string;
  readonly token_type: string;
  readonly expires_in_secs: number;
  readonly id_token_jwt?: string;
  readonly refresh_token?: string;
  readonly session_id: string;
}

export interface UnlockScreenRequest {
  readonly pin: string;
}

/** @deprecated Prefer `UnlockScreenRequest`. */
export type UnlockRequest = UnlockScreenRequest;

export interface SessionLine {
  readonly session_id: string;
  readonly is_current: boolean;
  readonly tenant_id: string;
  readonly place_id: string;
  readonly place_name: string;
  readonly site: string;
  readonly client: string;
  readonly device_name: string | null;
  readonly signed_in_at: string;
  readonly last_seen_at: string;
  readonly expires_at: string;
  readonly is_locked: boolean;
}

export interface SessionsResponse {
  readonly sessions: readonly SessionLine[];
}

export interface LogoutRequest {
  readonly session_id?: string;
  readonly revoke_all_sessions?: boolean;
}

export interface LogoutResponse {
  readonly revoked: boolean;
  readonly revoked_sessions: number;
}

export interface MePerson {
  readonly person_id: string;
  readonly membership_id: string;
  readonly place_id: string;
  readonly display_name: string | null;
  readonly locale: string | null;
  readonly screen_locked: boolean;
}

export interface MeResponse {
  readonly principal_kind: PrincipalKind;
  readonly subject: string;
  readonly tenant_id: string;
  readonly scopes: readonly string[];
  readonly amr: readonly string[];
  readonly session_id: string | null;
  readonly auth_method: string;
  readonly person?: MePerson;
}

export interface ScreenPinResponse {
  readonly is_set: boolean;
  readonly digits: number;
}

export interface SetScreenPinRequest {
  readonly pin: string;
}

export interface ExternalAccountMethod {
  readonly id: string;
  readonly provider: OAuthProviderKind;
  readonly issuer: string;
  readonly linked_at: string;
  readonly leaves_at?: string;
}

export interface PasskeyMethod {
  readonly id: string;
  readonly label: string;
  readonly backup_eligible: boolean;
  readonly backup_state: boolean;
  readonly created_at: string;
  readonly last_used_at?: string;
}

export interface TotpMethod {
  readonly activated_at: string;
  readonly recovery_codes_remaining: number;
}

export interface AccountSignInMethodsResponse {
  readonly external_accounts: readonly ExternalAccountMethod[];
  readonly passkeys: readonly PasskeyMethod[];
  readonly totp: TotpMethod | null;
}

/* -------------------------------------------------------------------------- */
/* Members & Invitations                                                      */
/* -------------------------------------------------------------------------- */

export interface MemberRoleResponse {
  readonly assignment_id: string;
  readonly role_id: string;
  readonly role_name: string;
  readonly is_owner: boolean;
  readonly place_id: string;
  readonly expires_at?: string;
}

export interface MemberCardResponse {
  readonly membership_id: string;
  readonly person_id: string;
  readonly tenant_id: string;
  readonly status: MembershipStatus;
  readonly person_status: PersonStatus;
  readonly display_name?: string;
  readonly locale?: string;
  readonly requires_second_factor: boolean;
  readonly recovery_pending_since?: string;
  readonly assignments: readonly MemberRoleResponse[];
  readonly contacts?: readonly ContactResponse[];
}

export interface MemberListQuery {
  readonly place_id?: string;
  readonly status?: MemberStatusFilter;
  readonly after?: string;
  readonly limit?: number;
}

export interface MemberListResponse {
  readonly members: readonly MemberCardResponse[];
  readonly next_after?: string;
}

export interface OnboardMemberRequest {
  readonly place_id: string;
  readonly email: string;
  readonly display_name?: string;
  readonly locale?: string;
  readonly role_id?: string;
  readonly requires_second_factor?: boolean;
  readonly expires_in_secs?: number;
  readonly expires_at?: string;
}

export interface OnboardMemberResponse {
  readonly invitation_id: string;
  readonly place_id: string;
  readonly role_id?: string;
  readonly email: string;
  readonly display_name?: string;
  readonly locale?: string;
  readonly requires_second_factor: boolean;
  readonly expires_at: string;
}

export interface RecoverMemberContactRequest {
  readonly lost_contact_id: string;
  readonly new_email: string;
}

export interface RecoverMemberContactResponse {
  readonly challenge_id: string;
  readonly expires_in_secs: number;
}

export interface InvitationListQuery {
  readonly place_id?: string;
}

export interface CreateInvitationRequest {
  readonly place_id: string;
  readonly email: string;
  readonly role_id: string;
  readonly locale?: string;
  readonly display_name?: string;
  readonly requires_second_factor?: boolean;
  readonly expires_in_secs?: number;
  readonly expires_at?: string;
}

export interface RenewInvitationRequest {
  readonly expires_in_secs?: number;
  readonly expires_at?: string;
}

export interface InvitationResponse {
  readonly id: string;
  readonly place_id: string;
  readonly email: string;
  readonly locale?: string;
  readonly role_id: string;
  readonly invited_by: string;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface InvitationListResponse {
  readonly invitations: readonly InvitationResponse[];
}

export interface InspectInvitationRequest {
  readonly tenant_id: string;
  readonly token: string;
}

export interface SaveRegistrationRequest {
  readonly tenant_id: string;
  readonly token: string;
  readonly display_name?: string;
  readonly locale?: string;
}

export interface InvitationInspectResponse {
  readonly place_id: string;
  readonly role_id?: string;
  readonly email: string;
  readonly locale?: string;
  readonly display_name?: string;
  readonly requires_second_factor: boolean;
  readonly expires_at: string;
  readonly existing_account: boolean;
}

export interface AcceptInvitationRequest {
  readonly tenant_id: string;
  readonly token: string;
  readonly password?: string;
  readonly display_name?: string;
  readonly locale?: string;
  readonly client?: ClientKind;
  readonly client_id?: string;
  readonly issue_id_token?: boolean;
  readonly nonce?: string;
}

export interface AcceptInvitationResponse extends LoginResponse {
  readonly role_granted: boolean;
}

export type AcceptInvitationOutcome =
  | { readonly kind: "accepted"; readonly response: AcceptInvitationResponse }
  | { readonly kind: "mfa_challenge"; readonly challenge: MfaChallengeResponse }
  | {
      readonly kind: "mfa_enrollment_required";
      readonly enrollment: MfaEnrollmentRequiredResponse;
    };

/* -------------------------------------------------------------------------- */
/* Rights & Roles                                                             */
/* -------------------------------------------------------------------------- */

export interface CanQuestion {
  readonly permission: string;
  readonly place_id: string;
}

export interface CanRequest {
  readonly subject_token?: string;
  readonly questions: readonly CanQuestion[];
}

export interface CanAnswer {
  readonly allowed: boolean;
  readonly reason?: DenialReasonCode;
}

export interface CanResponse {
  readonly active: boolean;
  readonly person_id?: string;
  readonly membership_id?: string;
  readonly answers: readonly CanAnswer[];
}

export interface RightsResponse {
  readonly place_id: string;
  readonly is_owner: boolean;
  readonly place_closed: boolean;
  readonly permissions: readonly string[];
}

export interface RoleItem {
  readonly id: string;
  readonly name: string;
  readonly is_owner: boolean;
  readonly permissions: readonly string[];
}

export interface RolesListResponse {
  readonly roles: readonly RoleItem[];
}

export interface CreateRoleRequest {
  readonly name: string;
  readonly permissions?: readonly string[];
}

export interface CreatedIdResponse {
  readonly id: string;
}

export interface EditRoleRequest {
  readonly name?: string;
  readonly add?: readonly string[];
  readonly remove?: readonly string[];
}

export interface AssignRoleRequest {
  readonly membership_id?: string;
  readonly service_client_id?: string;
  readonly role_id: string;
  readonly place_id: string;
  readonly expires_at?: string;
}

export interface SetPersonalPermissionRequest {
  readonly membership_id: string;
  readonly permission: string;
  readonly effect: PersonalEffect;
  readonly place_id: string;
  readonly expires_at?: string;
  readonly reason?: string;
}

/**
 * Permission specification provided by the host project catalog for checkbox role building.
 * Labels are intentionally excluded; the project's design system localizes by `code` and `group`.
 */
export interface PermissionCatalogItem {
  readonly code: string;
  readonly group: string;
  readonly scope: PermissionScope;
  readonly implies?: readonly string[];
  readonly confirmation?: ConfirmationRule;
  readonly performers?: readonly PermissionPerformer[];
}

/* -------------------------------------------------------------------------- */
/* Record Merges & Separation                                                 */
/* -------------------------------------------------------------------------- */

export type MergeConfirmFrom = "kept" | "gone" | "both";

export interface PlanMergeRequest {
  readonly kept: string;
  readonly gone: string;
  readonly second_access_token?: string | null;
}

export interface MergeNarrowedEntry {
  readonly record: string;
  readonly organization: string;
  readonly place: string;
  readonly permissions: readonly string[];
}

export interface MergePlanResponse {
  readonly kept: string;
  readonly gone: string;
  readonly status: string;
  readonly fingerprint: string;
  readonly confirmation_needed?: MergeConfirmFrom;
  readonly entrances_moved: number;
  readonly left_behind: readonly string[];
  readonly organizations: readonly string[];
  readonly other_organizations: number;
  readonly narrowed: readonly MergeNarrowedEntry[];
}

export interface MergeConfirmationRequest {
  readonly kept: string;
  readonly gone: string;
  readonly record: string;
  readonly fingerprint: string;
  readonly second_access_token?: string | null;
  readonly language?: string | null;
}

export interface MergeConfirmationResponse {
  readonly challenge_id: string;
  readonly expires_in_secs: number;
}

export interface MergeConfirmationCode {
  readonly challenge_id: string;
  readonly code: string;
}

export interface ExecuteMergeRequest {
  readonly kept: string;
  readonly gone: string;
  readonly fingerprint: string;
  readonly second_access_token?: string | null;
  readonly confirmations?: readonly MergeConfirmationCode[];
}

export interface MergeResponse {
  readonly id: string;
  readonly number: number;
  readonly kept: string;
  readonly gone: string;
  readonly merged_at: string;
  readonly undo_until: string;
  readonly organizations: readonly string[];
  readonly other_organizations: number;
}

export interface MergeListQuery {
  readonly person?: string;
}

export interface MergeHistoryEntry {
  readonly id: string;
  readonly number: number;
  readonly kept: string;
  readonly gone: string;
  readonly merged_at: string;
  readonly undo_until: string;
  readonly undone_at?: string;
}

export interface MergeHistoryResponse {
  readonly merges: readonly MergeHistoryEntry[];
}

export interface MergeStayedEntry {
  readonly row: string;
  readonly id: string;
  readonly organization?: string;
  readonly reason: string;
}

export interface SeparationPlanResponse {
  readonly merge_id: string;
  readonly fingerprint: string;
  readonly gone_cannot_sign_in: boolean;
  readonly organizations: readonly string[];
  readonly other_organizations: number;
  readonly stayed: readonly MergeStayedEntry[];
  readonly denies_copied: number;
  readonly rows_revoked: number;
}

export interface ExecuteSeparationRequest {
  readonly fingerprint: string;
}

export interface SeparationResponse {
  readonly merge_id: string;
  readonly kept: string;
  readonly gone: string;
  readonly separated_at: string;
  readonly organizations: readonly string[];
  readonly other_organizations: number;
}

/* -------------------------------------------------------------------------- */
/* Privacy, Erasure & Personal Data Export                                    */
/* -------------------------------------------------------------------------- */

export interface RequestErasureRequest {
  readonly jurisdiction?: ErasureJurisdiction;
  readonly grace_secs?: number;
}

export interface CancelErasureRequest {
  readonly tenant_id?: string;
  readonly identifier?: string;
  readonly password?: string;
  readonly totp_code?: string;
  readonly recovery_code?: string;
}

export interface ErasureStatusResponse {
  readonly erasure_id: string;
  readonly stage: ErasureStage;
  readonly asked_at: string;
  readonly until?: string;
  readonly due_by?: string;
  readonly held?: readonly string[];
  readonly erased_at?: string;
}

export interface ExportedProfile {
  readonly person_id: string;
  readonly status: PersonStatus | (string & {});
  readonly display_name?: string;
  readonly name_confirmed_at?: string;
  readonly locale?: string;
  readonly created_at: string;
}

export interface ExportedContact {
  readonly id: string;
  readonly kind: ContactKind;
  readonly value: string;
  readonly verified_at?: string;
  readonly is_primary: boolean;
  readonly used_for: string;
}

export interface ExportedMembership {
  readonly tenant_id: string;
  readonly membership_id: string;
  readonly status: MembershipStatus | (string & {});
}

export interface AcceptedText {
  readonly label: string;
  readonly language: string;
  readonly digest: string;
  readonly link: string;
  readonly lasts_until?: string;
}

export interface ExportedConsent {
  readonly code: string;
  readonly organization_id?: string;
  readonly at: string;
  readonly method: string;
  readonly basis?: string;
  readonly accepted?: AcceptedText;
}

export interface ExportedSession {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly place_id: string;
  readonly client_id: string;
  readonly origin: string;
  readonly platform: string;
  readonly methods: readonly string[];
  readonly authenticated_at: string;
  readonly last_seen_at: string;
  readonly idle_expires_at: string;
  readonly expires_at: string;
  readonly locked_at?: string;
}

export interface ExportedExternalIdentity {
  readonly id: string;
  readonly provider_kind: string;
  readonly issuer: string;
  readonly subject: string;
  readonly used_for: string;
  readonly linked_at: string;
}

export interface ExportedPasskey {
  readonly id: string;
  readonly rp_id: string;
  readonly label: string;
  readonly backup_eligible: boolean;
  readonly backup_state: boolean;
  readonly created_at: string;
  readonly last_used_at?: string;
}

export interface PersonalDataExportResponse {
  readonly exported_at: string;
  readonly profile: ExportedProfile;
  readonly contacts: readonly ExportedContact[];
  readonly memberships: readonly ExportedMembership[];
  readonly consents: readonly ExportedConsent[];
  readonly sessions: readonly ExportedSession[];
  readonly external_identities: readonly ExportedExternalIdentity[];
  readonly passkeys: readonly ExportedPasskey[];
  readonly open_erasure?: ErasureStatusResponse;
}
