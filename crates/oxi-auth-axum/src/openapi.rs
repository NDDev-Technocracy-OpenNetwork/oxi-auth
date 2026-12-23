//! OpenAPI 3.1 contract for every HTTP route mounted by `oxi-auth-axum`.
//!
//! Exposed purely as a Rust API ([`openapi`]) and via the `oxi-auth-server openapi` CLI
//! subcommand; no `/openapi.json` HTTP endpoint is mounted by default.

use oxi_auth_core::access_key::Caller;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::contact::ContactKind;
use oxi_auth_core::dto::{
    AcceptConsentRequest, AcceptInvitationRequest, AcceptInvitationResponse, AcceptResultRequest,
    AcceptedText, AccountSignInMethodsResponse, AddAgentRequest, AddContactRequest,
    AddServiceRequest, AddTrustedNetworkRequest, AddressProofRequiredResponse, AgentView, AsAgent,
    AssignRoleRequest, AuditEntryView, AuditExportQuery, AuditListQuery, AuditPageResponse,
    CanAnswer, CanQuestion, CanRequest, CanResponse, CancelErasureRequest, ChangedResponse,
    CheckWorkRequest, ClaimConsentsRequest, ClaimConsentsResponse, ConsentAsk, ConsentEntry,
    ConsentFrom, ConsentHistoryResponse, ConsentReason, ConsentText, ConsentsDueResponse,
    ContactResponse, CreateInvitationRequest, CreateRoleRequest, CreatedIdResponse,
    DelegateRequest, DelegationEnd, DelegationView, EarlyConsentRequest, EarlyConsentResponse,
    EditRoleRequest, EmailOtpStartRequest, EmailOtpStartResponse, EmailOtpVerifyRequest,
    EmailOtpVerifyResponse, ErasureStatusResponse, ErrorResponse, ExchangeSessionRequest,
    ExecuteMergeRequest, ExecuteSeparationRequest, ExportedConsent, ExportedContact,
    ExportedExternalIdentity, ExportedMembership, ExportedPasskey, ExportedProfile,
    ExportedSession, ExternalAccountMethod, HealthResponse, InspectInvitationRequest,
    InvitationInspectResponse, InvitationListResponse, InvitationResponse, IssueKeyRequest,
    IssuedKeyResponse, KeyView, LoginCodeRequest, LoginRequest, LoginResponse, LogoutRequest,
    LogoutResponse, MePerson, MeResponse, MemberCardResponse, MemberListResponse,
    MemberRoleResponse, MergeConfirmFrom, MergeConfirmationCode, MergeConfirmationRequest,
    MergeConfirmationResponse, MergeHistoryEntry, MergeHistoryResponse, MergeNarrowedEntry,
    MergePlanResponse, MergeResponse, MergeStayedEntry, MfaChallengeResponse, MfaCompleteRequest,
    MfaEmailStartRequest, MfaEmailStartResponse, MfaEnrollmentRequiredResponse,
    MfaRequiredResponse, OAuthCallbackRequest, OAuthCallbackResponse, OAuthFormPostRequest,
    OAuthLinkResponse, OAuthLoginResponse, OAuthStartRequest, OAuthStartResponse,
    OnboardMemberRequest, OnboardMemberResponse, OwnNameStartRequest, OwnNameStartResponse,
    PasskeyAuthFinishRequest, PasskeyAuthStartRequest, PasskeyAuthStartResponse, PasskeyMethod,
    PasskeyRegisterFinishRequest, PasskeyRegisterFinishResponse, PasskeyRegisterStartRequest,
    PasskeyRegisterStartResponse, PersonalDataExportResponse, PersonalEffectDto,
    PhoneCodeStartRequest, PhoneCodeStartResponse, PhoneCodeVerifyRequest, PhoneCodeVerifyResponse,
    PhoneCodeVerifySuccess, PlanMergeRequest, ReadyResponse, ReceiptView, ReceiptsQuery,
    ReceiptsResponse, RecoverMemberContactRequest, RecoverMemberContactResponse,
    RecoveryCodeVerifyRequest, RecoveryCodeVerifyResponse, RecoveryPasswordRequest, RefreshRequest,
    RefreshResponse, RegisterTrustedComputerRequest, RemovalScheduledResponse,
    RenewInvitationRequest, ReplaceKeyRequest, RequestErasureRequest, RevokeDelegationRequest,
    RightsResponse, RoleItem, RolesListResponse, SaveRegistrationRequest, ScreenPinResponse,
    SeparationPlanResponse, SeparationResponse, ServiceTokenRequest, ServiceTokenResponse,
    ServiceView, SessionLine, SessionsResponse, SetOnlyFromTrustedRequest,
    SetPersonalPermissionRequest, SetScreenPinRequest, SignInMethodsResponse, TelegramAuthRequest,
    TotpConfirmRequest, TotpEnrollResponse, TotpMethod, TotpVerifyRequest, TotpVerifyResponse,
    TrustedComputerIssuedResponse, TrustedComputerResponse, TrustedNetworkResponse,
    TrustedPlacesResponse, UnlockRequest, UnlockScreenRequest, WithdrawConsentRequest,
    WithdrawConsentResponse, WorkRefusedResponse, WorkState, WorkSubject,
};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::jwt::{AkpJwk, JwkSet, OkpJwk, PublicJwk};
use oxi_auth_core::oauth::{OAuthProviderKind, SuggestedName};
use oxi_auth_core::principal::PrincipalKind;
use oxi_auth_core::privacy::ErasureJurisdiction;
use oxi_auth_core::recovery::RecentAddition;
use oxi_auth_core::sign_in::{FirstStep, TrustedPlaceRule};
use utoipa::openapi::Components;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::rooms;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Components::new);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "Short-lived Ed25519 / ML-DSA access token (`at+jwt`) or scoped MFA enrollment token (`mfa-enroll+jwt`). When opt-in RFC 9449 DPoP is enabled and the token carries `cnf.jkt`, present `Authorization: DPoP <token>` together with a matching `DPoP` proof header.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "dpop_proof",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "DPoP",
                "Optional or required RFC 9449 DPoP proof JWT (`typ: dpop+jwt`, `EdDSA` or `ES256`) binding access tokens to a client key when `AuthBuilder::dpop_mode` is enabled.",
            ))),
        );
        components.add_security_scheme(
            "challenge_gate",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-Auth-Challenge",
                "Optional vendor-agnostic anti-bot challenge assertion evaluated by `AuthBuilder::challenge_gate` on anonymous sensitive endpoints (`403 challenge_required` on refusal).",
            ))),
        );
        components.add_security_scheme(
            "refresh_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "__Host-oxi_refresh",
                "Browser HttpOnly SameSite=Strict refresh token cookie (cookie name configured via AuthSetup::session_cookie).",
            ))),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Oxi Auth API",
        description = "Pure-Rust multi-tenant authentication, session rotation, MFA, Passkeys, OAuth 2.1, consents, and privacy erasure endpoints."
    ),
    paths(
        rooms::system::access_keys,
        rooms::system::id_keys,
        rooms::system::healthz,
        rooms::system::readyz,
        rooms::sign_in::login,
        rooms::sign_in::code::login_with_code,
        rooms::sign_in::methods::sign_in_methods,
        rooms::sign_in_methods::list,
        rooms::sign_in_methods::remove_external,
        rooms::sign_in_methods::cancel_external_removal,
        rooms::sign_in_methods::remove_passkey,
        rooms::sign_in_methods::remove_totp,
        rooms::second_factor::complete::mfa_email_start,
        rooms::second_factor::complete::mfa_complete,
        rooms::second_factor::totp::totp_enroll,
        rooms::second_factor::totp::totp_confirm,
        rooms::second_factor::totp::totp_verify,
        rooms::second_factor::totp::totp_recovery,
        rooms::sessions::refresh::refresh,
        rooms::sessions::refresh::unlock,
        rooms::sessions::refresh::lock,
        rooms::sessions::list,
        rooms::sessions::logout,
        rooms::sessions::me,
        rooms::older_sessions::exchange,
        rooms::passkeys::passkey_register_start,
        rooms::passkeys::passkey_register_finish,
        rooms::passkeys::passkey_auth_start,
        rooms::passkeys::passkey_auth_finish,
        rooms::external::oauth_start,
        rooms::external::oauth_callback,
        rooms::external::form_post::oauth_form_post,
        rooms::external::telegram::oauth_telegram,
        rooms::mail::email_otp_start,
        rooms::mail::email_otp_verify,
        rooms::invitations::list_invitations,
        rooms::invitations::create_invitation,
        rooms::invitations::revoke_invitation,
        rooms::invitations::renew_invitation,
        rooms::invitations::inspect_invitation,
        rooms::invitations::save_registration,
        rooms::invitations::accept_invitation,
        rooms::members::list_members,
        rooms::members::onboard_member,
        rooms::members::member_card,
        rooms::members::suspend_member,
        rooms::members::resume_member,
        rooms::members::end_member,
        rooms::members::sign_out_member,
        rooms::members::recover_member_contact,
        rooms::members::confirm_member_recovery,
        rooms::own_names::start,
        rooms::phone::phone_code_start,
        rooms::phone::phone_code_verify,
        rooms::recovery::recovery_password,
        rooms::contacts::list,
        rooms::contacts::add,
        rooms::contacts::remove,
        rooms::contacts::make_primary,
        rooms::contacts::cancel_removal,
        rooms::rights::can,
        rooms::rights::my_rights,
        rooms::roles::list_roles,
        rooms::roles::create_role,
        rooms::roles::edit_role,
        rooms::roles::retire_role,
        rooms::roles::assign_role,
        rooms::roles::revoke_assignment,
        rooms::roles::set_personal,
        rooms::roles::lift_personal,
        rooms::merges::plan_merge,
        rooms::merges::confirmation::request_confirmation,
        rooms::merges::list_merges,
        rooms::merges::execute_merge,
        rooms::merges::plan_separation,
        rooms::merges::execute_separation,
        rooms::screen_pins::show,
        rooms::screen_pins::set,
        rooms::screen_pins::remove,
        rooms::screen_pins::lock,
        rooms::screen_pins::unlock,
        rooms::trusted_places::list_trusted_places,
        rooms::trusted_places::add_network,
        rooms::trusted_places::revoke_network,
        rooms::trusted_places::register_computer,
        rooms::trusted_places::revoke_computer,
        rooms::trusted_places::set_member_restriction,
        rooms::services::service_token,
        rooms::services::services,
        rooms::services::add_service,
        rooms::services::switch_on,
        rooms::services::switch_off,
        rooms::keys::current_key,
        rooms::keys::agent_keys,
        rooms::keys::issue_agent_key,
        rooms::keys::revoke_agent_key,
        rooms::keys::replace_agent_key,
        rooms::keys::service_keys,
        rooms::keys::issue_service_key,
        rooms::keys::revoke_service_key,
        rooms::keys::replace_service_key,
        rooms::work::list_agents,
        rooms::work::add_agent,
        rooms::work::disable_agent,
        rooms::work::enable_agent,
        rooms::work::delegate,
        rooms::work::revoke_delegation,
        rooms::work::accept_result,
        rooms::work::check_work,
        rooms::work::receipts,
        rooms::audit::list_audit,
        rooms::audit::export_audit,
        rooms::consents::history,
        rooms::consents::due,
        rooms::consents::accept,
        rooms::consents::withdraw,
        rooms::consents::claim,
        rooms::consents::early_due,
        rooms::consents::accept_early,
        rooms::erasure::request_erasure,
        rooms::erasure::erasure_status,
        rooms::erasure::cancel_erasure,
        rooms::erasure::export_personal_data,
    ),
    components(schemas(
        AcceptConsentRequest,
        AcceptInvitationRequest,
        AcceptInvitationResponse,
        AcceptResultRequest,
        AcceptedText,
        AccountSignInMethodsResponse,
        AddAgentRequest,
        AddContactRequest,
        AddServiceRequest,
        AddTrustedNetworkRequest,
        AddressProofRequiredResponse,
        AgentView,
        AkpJwk,
        AsAgent,
        AssignRoleRequest,
        AuditEntryView,
        AuditExportQuery,
        AuditListQuery,
        AuditPageResponse,
        Caller,
        CanAnswer,
        CanQuestion,
        CanRequest,
        CanResponse,
        CancelErasureRequest,
        ChangedResponse,
        CheckWorkRequest,
        ClaimConsentsRequest,
        ClaimConsentsResponse,
        ClientKind,
        ConsentAsk,
        ConsentEntry,
        ConsentFrom,
        ConsentHistoryResponse,
        ConsentReason,
        ConsentText,
        ConsentsDueResponse,
        ContactKind,
        ContactResponse,
        CreateInvitationRequest,
        CreateRoleRequest,
        CreatedIdResponse,
        DelegateRequest,
        DelegationEnd,
        DelegationView,
        EarlyConsentRequest,
        EarlyConsentResponse,
        EditRoleRequest,
        EmailOtpPurpose,
        EmailOtpStartRequest,
        EmailOtpStartResponse,
        EmailOtpVerifyRequest,
        EmailOtpVerifyResponse,
        ErasureJurisdiction,
        ErasureStatusResponse,
        ErrorResponse,
        ExchangeSessionRequest,
        ExecuteMergeRequest,
        ExecuteSeparationRequest,
        ExportedConsent,
        ExportedContact,
        ExportedExternalIdentity,
        ExportedMembership,
        ExportedPasskey,
        ExportedProfile,
        ExportedSession,
        ExternalAccountMethod,
        FirstStep,
        HealthResponse,
        InspectInvitationRequest,
        InvitationInspectResponse,
        InvitationListResponse,
        InvitationResponse,
        IssueKeyRequest,
        IssuedKeyResponse,
        JwkSet,
        KeyView,
        LoginCodeRequest,
        LoginRequest,
        LoginResponse,
        LogoutRequest,
        LogoutResponse,
        MePerson,
        MeResponse,
        MemberCardResponse,
        MemberListResponse,
        MemberRoleResponse,
        MergeConfirmFrom,
        MergeConfirmationCode,
        MergeConfirmationRequest,
        MergeConfirmationResponse,
        MergeHistoryEntry,
        MergeHistoryResponse,
        MergeNarrowedEntry,
        MergePlanResponse,
        MergeResponse,
        MergeStayedEntry,
        MfaChallengeResponse,
        MfaCompleteRequest,
        MfaEmailStartRequest,
        MfaEmailStartResponse,
        MfaEnrollmentRequiredResponse,
        MfaRequiredResponse,
        OAuthCallbackRequest,
        OAuthCallbackResponse,
        OAuthFormPostRequest,
        OAuthLinkResponse,
        OAuthLoginResponse,
        OAuthProviderKind,
        OAuthStartRequest,
        OAuthStartResponse,
        OnboardMemberRequest,
        OnboardMemberResponse,
        OkpJwk,
        OwnNameStartRequest,
        OwnNameStartResponse,
        PasskeyAuthFinishRequest,
        PasskeyAuthStartRequest,
        PasskeyAuthStartResponse,
        PasskeyMethod,
        PasskeyRegisterFinishRequest,
        PasskeyRegisterFinishResponse,
        PasskeyRegisterStartRequest,
        PasskeyRegisterStartResponse,
        PersonalDataExportResponse,
        PersonalEffectDto,
        PhoneCodeStartRequest,
        PhoneCodeStartResponse,
        PhoneCodeVerifyRequest,
        PhoneCodeVerifyResponse,
        PhoneCodeVerifySuccess,
        PlanMergeRequest,
        PrincipalKind,
        PublicJwk,
        ReadyResponse,
        ReceiptView,
        ReceiptsQuery,
        ReceiptsResponse,
        RecentAddition,
        RecoverMemberContactRequest,
        RecoverMemberContactResponse,
        RecoveryCodeVerifyRequest,
        RecoveryCodeVerifyResponse,
        RecoveryPasswordRequest,
        RefreshRequest,
        RefreshResponse,
        RegisterTrustedComputerRequest,
        RemovalScheduledResponse,
        RenewInvitationRequest,
        ReplaceKeyRequest,
        RequestErasureRequest,
        RevokeDelegationRequest,
        RightsResponse,
        RoleItem,
        RolesListResponse,
        SaveRegistrationRequest,
        ScreenPinResponse,
        SeparationPlanResponse,
        SeparationResponse,
        ServiceTokenRequest,
        ServiceTokenResponse,
        ServiceView,
        SessionLine,
        SessionsResponse,
        SetOnlyFromTrustedRequest,
        SetPersonalPermissionRequest,
        SetScreenPinRequest,
        SignInMethodsResponse,
        SuggestedName,
        TelegramAuthRequest,
        TotpConfirmRequest,
        TotpEnrollResponse,
        TotpMethod,
        TotpVerifyRequest,
        TotpVerifyResponse,
        TrustedComputerIssuedResponse,
        TrustedComputerResponse,
        TrustedNetworkResponse,
        TrustedPlaceRule,
        TrustedPlacesResponse,
        UnlockRequest,
        UnlockScreenRequest,
        WithdrawConsentRequest,
        WithdrawConsentResponse,
        WorkRefusedResponse,
        WorkState,
        WorkSubject,
    )),
    modifiers(&SecurityAddon),
    tags(
        (name = "system", description = "Liveness, readiness, and public signing key sets"),
        (name = "sign_in", description = "Primary sign-in methods, password sign-in, and email-code sign-in"),
        (name = "sign_in_methods", description = "Signed-in person's linked external accounts, passkeys, and TOTP management"),
        (name = "second_factor", description = "MFA completion, second-step email code, TOTP enrollment/verification, and recovery codes"),
        (name = "sessions", description = "Session listing, refresh rotation, screen lock/unlock, logout, and caller profile"),
        (name = "passkeys", description = "WebAuthn Level 3 Passkey registration and authentication"),
        (name = "external", description = "OAuth 2.1, Apple form_post callback, and Telegram Mini App sign-in"),
        (name = "mail", description = "One-time email codes (non-MFA)"),
        (name = "invitations", description = "Organization invitations and server-side unfinished registration"),
        (name = "members", description = "Organization members, counter onboarding, lifecycle actions, and employee-assisted recovery"),
        (name = "phone", description = "One-time phone codes via voice call with fallback SMS (non-MFA)"),
        (name = "recovery", description = "Account recovery and password reset"),
        (name = "contacts", description = "Signed-in person's email and phone contacts"),
        (name = "rights", description = "Permission evaluation (/can) and caller effective permissions (/rights)"),
        (name = "roles", description = "Organization roles, assignments, and personal permission overrides"),
        (name = "merges", description = "Planning, confirming, executing, listing, and undoing person record merges"),
        (name = "screen_pins", description = "Per-person screen unlock PIN management"),
        (name = "trusted_places", description = "Organization trusted CIDR networks, trusted computers, and member restrictions"),
        (name = "services", description = "Organization services and short-lived M2M access tokens"),
        (name = "keys", description = "Access keys of agents and services"),
        (name = "work", description = "Agents, work delegations, result receipts, and work checks"),
        (name = "audit", description = "Organization audit log search and streaming NDJSON export"),
        (name = "consents", description = "Consent demands, acceptance, withdrawal, and pre-registration claiming"),
        (name = "erasure", description = "GDPR / KZ 94-V / RF 152-FZ personal data erasure"),
    )
)]
struct AuthApi;

/// Build the OpenAPI 3.1 specification describing every route mounted by `oxi-auth-axum`.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    AuthApi::openapi()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn refresh_and_unlock_document_credentials_and_refusals() {
        let doc = serde_json::to_value(openapi()).unwrap();
        for path in ["/v1/auth/refresh", "/v1/auth/unlock"] {
            let post = &doc["paths"][path]["post"];
            let security = post["security"].as_array().unwrap();
            assert!(security.iter().any(|s| s == &serde_json::json!({})));
            assert!(security.iter().any(|s| s["refresh_cookie"].is_array()));
            let description = post["description"].as_str().unwrap();
            for term in ["exactly one", "refresh cookie", "refresh_token"] {
                assert!(description.contains(term), "{path} missing {term}");
            }
            let responses = &post["responses"];
            let unauthorized = responses["401"]["description"].as_str().unwrap();
            for code in ["invalid_session", "invalid_dpop_proof", "invalid_token"] {
                assert!(unauthorized.contains(code), "{path} missing {code}");
            }
            assert!(
                responses["423"]["description"]
                    .as_str()
                    .is_some_and(|s| s.contains("session_locked"))
            );
        }
    }

    #[test]
    fn openapi_builds_and_serializes_to_valid_json() {
        let doc = openapi();
        let json = serde_json::to_string_pretty(&doc).expect("serialize OpenAPI JSON");
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("OpenAPI output must be valid JSON");

        assert!(
            parsed["openapi"]
                .as_str()
                .is_some_and(|v| v.starts_with("3.1.")),
            "expected OpenAPI 3.1.x, got {}",
            parsed["openapi"]
        );

        let schemes = parsed["components"]["securitySchemes"]
            .as_object()
            .expect("securitySchemes object");
        assert!(schemes.contains_key("bearer_auth"));
        assert!(schemes.contains_key("dpop_proof"));
        assert!(schemes.contains_key("challenge_gate"));
        assert!(schemes.contains_key("refresh_cookie"));

        let schemas = parsed["components"]["schemas"]
            .as_object()
            .expect("components.schemas object");
        for required in [
            "ErrorResponse",
            "LoginRequest",
            "LoginCodeRequest",
            "LoginResponse",
            "AddressProofRequiredResponse",
            "ExchangeSessionRequest",
            "SignInMethodsResponse",
            "MfaRequiredResponse",
            "MfaEmailStartRequest",
            "MfaEmailStartResponse",
            "RefreshResponse",
            "UnlockRequest",
            "SessionsResponse",
            "SessionLine",
            "AccountSignInMethodsResponse",
            "ExternalAccountMethod",
            "PasskeyMethod",
            "TotpMethod",
            "OAuthProviderKind",
            "MeResponse",
            "EmailOtpStartResponse",
            "PhoneCodeStartRequest",
            "PhoneCodeStartResponse",
            "PhoneCodeVerifyRequest",
            "PhoneCodeVerifyResponse",
            "PhoneCodeVerifySuccess",
            "AddContactRequest",
            "ContactResponse",
            "RemovalScheduledResponse",
            "RecentAddition",
            "RecoveryPasswordRequest",
            "ScreenPinResponse",
            "SetScreenPinRequest",
            "UnlockScreenRequest",
            "TrustedPlacesResponse",
            "CanRequest",
            "CanResponse",
            "RolesListResponse",
            "MergePlanResponse",
            "SeparationResponse",
            "ServiceTokenRequest",
            "ServiceTokenResponse",
            "IssuedKeyResponse",
            "Caller",
            "AsAgent",
            "AuditListQuery",
            "AuditExportQuery",
            "AuditEntryView",
            "AuditPageResponse",
            "ReceiptsQuery",
            "ReceiptsResponse",
            "ConsentsDueResponse",
            "CreateInvitationRequest",
            "InvitationInspectResponse",
            "InvitationListResponse",
            "AcceptInvitationRequest",
            "AcceptInvitationResponse",
            "MemberCardResponse",
            "MemberListResponse",
            "OnboardMemberRequest",
            "OnboardMemberResponse",
            "RecoverMemberContactRequest",
            "RecoverMemberContactResponse",
            "CancelErasureRequest",
            "ErasureStatusResponse",
            "PersonalDataExportResponse",
            "OAuthProviderKind",
            "AkpJwk",
            "OkpJwk",
            "PublicJwk",
            "JwkSet",
        ] {
            assert!(
                schemas.contains_key(required),
                "missing schema '{required}'"
            );
        }

        // Every internal `$ref` must resolve to an existing component schema.
        let mut refs = BTreeSet::new();
        collect_schema_refs(&parsed, &mut refs);
        assert!(
            !refs.is_empty(),
            "OpenAPI spec must reference component schemas"
        );
        for target in &refs {
            assert!(
                schemas.contains_key(target),
                "dangling schema $ref '#/components/schemas/{target}'"
            );
        }

        // Verify query parameter structs expand as `in: "query"` on their endpoints.
        for (path, expected_param) in [
            ("/v1/auth/audit", "cursor"),
            ("/v1/auth/audit/export", "cursor"),
            ("/v1/auth/invitations", "place_id"),
            ("/v1/auth/members", "status"),
            ("/v1/auth/work/receipts", "after_state"),
        ] {
            let params = parsed["paths"][path]["get"]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("missing GET query parameters on {path}"));
            let found = params.iter().find(|p| p["name"] == expected_param);
            let param = found.unwrap_or_else(|| {
                panic!("missing parameter '{expected_param}' on {path}: {params:?}")
            });
            assert_eq!(
                param["in"], "query",
                "parameter '{expected_param}' on {path} must be in query"
            );
        }

        // Verify work 400 responses use ErrorResponse (matching KeyError/cursor IntoResponse).
        for (path, method) in [
            ("/v1/auth/work/results", "post"),
            ("/v1/auth/work/receipts", "get"),
        ] {
            let schema_ref = parsed["paths"][path][method]["responses"]["400"]["content"]
                ["application/json"]["schema"]["$ref"]
                .as_str();
            assert_eq!(
                schema_ref,
                Some("#/components/schemas/ErrorResponse"),
                "{method} {path} 400 response must reference ErrorResponse"
            );
        }

        // Verify `POST /v1/auth/phone-code/verify` 200 response documents both `LoginResponse`
        // (for `purpose = sign_in`) and `PhoneCodeVerifyResponse` (for other purposes).
        let phone_verify_200 = parsed["paths"]["/v1/auth/phone-code/verify"]["post"]["responses"]
            ["200"]["content"]["application/json"]["schema"]["$ref"]
            .as_str();
        assert_eq!(
            phone_verify_200,
            Some("#/components/schemas/PhoneCodeVerifySuccess"),
            "POST /v1/auth/phone-code/verify 200 response must reference PhoneCodeVerifySuccess"
        );
        let phone_verify_union = schemas["PhoneCodeVerifySuccess"]
            .get("oneOf")
            .or_else(|| schemas["PhoneCodeVerifySuccess"].get("anyOf"))
            .and_then(serde_json::Value::as_array)
            .expect("PhoneCodeVerifySuccess must serialize as OpenAPI oneOf/anyOf");
        let union_refs: BTreeSet<&str> = phone_verify_union
            .iter()
            .filter_map(|v| v["$ref"].as_str())
            .collect();
        assert_eq!(
            union_refs,
            BTreeSet::from([
                "#/components/schemas/LoginResponse",
                "#/components/schemas/PhoneCodeVerifyResponse",
            ]),
            "PhoneCodeVerifySuccess must cover both LoginResponse and PhoneCodeVerifyResponse"
        );

        // Verify 400/409/413/421 and 500 invalid_config responses are documented.
        for (path, method, status) in [
            ("/v1/auth/passkeys/register/start", "post", "400"),
            ("/v1/auth/passkeys/register/start", "post", "409"),
            ("/v1/auth/passkeys/register/start", "post", "421"),
            ("/v1/auth/passkeys/auth/start", "post", "403"),
            ("/v1/auth/passkeys/auth/start", "post", "421"),
            ("/v1/auth/recovery/password", "post", "403"),
            ("/v1/auth/email-otp/verify", "post", "421"),
            ("/v1/auth/oauth/start", "post", "421"),
            ("/v1/auth/own/{way}/start", "post", "421"),
            ("/v1/auth/phone-code/start", "post", "421"),
            ("/v1/auth/phone-code/verify", "post", "421"),
            ("/v1/auth/oauth/start", "post", "500"),
            ("/v1/auth/oauth/callback", "post", "500"),
            ("/v1/auth/oauth/callback/form", "post", "413"),
            ("/v1/auth/oauth/callback/form", "post", "500"),
            ("/v1/auth/screen-pin/lock", "post", "423"),
            (
                "/v1/auth/sign-in-methods/external/{account_id}",
                "delete",
                "429",
            ),
            (
                "/v1/auth/sign-in-methods/external/{account_id}/cancel-removal",
                "post",
                "429",
            ),
            (
                "/v1/auth/sign-in-methods/passkeys/{passkey_id}",
                "delete",
                "429",
            ),
            ("/v1/auth/sign-in-methods/totp", "delete", "429"),
        ] {
            assert!(
                parsed["paths"][path][method]["responses"][status].is_object(),
                "missing status {status} on {method} {path}"
            );
        }

        // Verify X-Auth-Challenge and DPoP header parameters are documented on key routes.
        for (path, header_name) in [
            ("/v1/auth/login", "X-Auth-Challenge"),
            ("/v1/auth/login", "DPoP"),
            ("/v1/auth/login/code", "X-Auth-Challenge"),
            ("/v1/auth/login/code", "DPoP"),
            ("/v1/auth/email-otp/start", "X-Auth-Challenge"),
            ("/v1/auth/mfa/email/start", "X-Auth-Challenge"),
            ("/v1/auth/phone-code/start", "X-Auth-Challenge"),
            ("/v1/auth/phone-code/verify", "X-Auth-Challenge"),
            ("/v1/auth/phone-code/verify", "DPoP"),
            ("/v1/auth/own/{way}/start", "X-Auth-Challenge"),
            ("/v1/auth/recovery/password", "X-Auth-Challenge"),
            ("/v1/auth/oauth/start", "X-Auth-Challenge"),
            ("/v1/auth/passkeys/auth/start", "X-Auth-Challenge"),
            ("/v1/auth/refresh", "DPoP"),
            ("/v1/auth/oauth/token", "DPoP"),
        ] {
            let params = parsed["paths"][path]["post"]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("missing POST header parameters on {path}"));
            let param = params
                .iter()
                .find(|p| p["name"] == header_name)
                .unwrap_or_else(|| {
                    panic!("missing header parameter '{header_name}' on {path}: {params:?}")
                });
            assert_eq!(param["in"], "header");
        }
    }

    /// Every route mounted by `rooms::auth_routes()` and `rooms::health_routes()` MUST appear in
    /// `openapi().paths` (and vice versa), so new rooms cannot forget OpenAPI annotations.
    #[test]
    fn every_registered_route_is_documented_in_openapi() {
        let router = rooms::auth_routes().merge(rooms::health_routes());
        let debug = format!("{router:?}");
        let (_, paths) = debug.split_once("Node { paths: ").expect("path table");
        let (paths, _) = paths.split_once("fallback_router").expect("table end");
        let router_paths: BTreeSet<String> = paths
            .split('"')
            .filter(|text| text.starts_with('/'))
            .map(str::to_owned)
            .collect();

        assert!(
            !router_paths.contains("/openapi.json"),
            "/openapi.json must not be mounted by default"
        );

        let spec = openapi();
        let spec_paths: BTreeSet<String> = spec.paths.paths.keys().cloned().collect();

        let missing: Vec<&String> = router_paths.difference(&spec_paths).collect();
        let extra: Vec<&String> = spec_paths.difference(&router_paths).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "OpenAPI paths diverged from mounted router!\nmissing from OpenAPI: {missing:?}\nextra in OpenAPI: {extra:?}"
        );
    }

    fn collect_schema_refs(value: &serde_json::Value, refs: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(target) = map
                    .get("$ref")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| s.strip_prefix("#/components/schemas/"))
                {
                    refs.insert(target.to_owned());
                }
                for child in map.values() {
                    collect_schema_refs(child, refs);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_schema_refs(item, refs);
                }
            }
            _ => {}
        }
    }
}
