//! Contract test for exported TypeScript DTO bindings (`ts-rs`).
//!
//! Exports every public HTTP DTO in `oxi_auth_core::dto` to a temporary directory and asserts:
//! 1. Every public `struct` / `enum` declared under `src/dto/` implements `TS + ToSchema + Debug`
//!    and is listed here (no silent drift when new DTOs are added).
//! 2. Zero occurrences of the TypeScript `any` type in any generated `.ts` file
//!    (`zero_any_in_typescript`).
//! 3. Every relative import across generated `.ts` files resolves to an existing exported file
//!    and names an exported type/interface.
//! 4. The exported file set is complete, stable, and byte-for-byte deterministic across runs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::fs;
use std::path::{Component, Path, PathBuf};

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
use ts_rs::{Config, TS};
use utoipa::ToSchema;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "oxi-auth-ts-bindings-{label}-{}",
            Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Statically requires `TS + ToSchema + Debug` for every exported HTTP DTO.
fn export_dto<T: TS + ToSchema + Debug + 'static>(cfg: &Config, exported: &mut BTreeSet<String>) {
    let ts_name = <T as TS>::name(cfg);
    let schema_name = <T as ToSchema>::name();
    assert_eq!(
        ts_name, schema_name,
        "TS name and OpenAPI ToSchema name diverge for {ts_name}"
    );
    T::export_all(cfg).unwrap_or_else(|err| panic!("export {ts_name} failed: {err}"));
    exported.insert(ts_name);
}

fn export_all_dtos(dir: &Path) -> BTreeSet<String> {
    let cfg = Config::new().with_large_int("number").with_out_dir(dir);
    let mut exported = BTreeSet::new();

    // audit.rs
    export_dto::<AuditEntryView>(&cfg, &mut exported);
    export_dto::<AuditExportQuery>(&cfg, &mut exported);
    export_dto::<AuditListQuery>(&cfg, &mut exported);
    export_dto::<AuditPageResponse>(&cfg, &mut exported);

    // consents.rs
    export_dto::<AcceptConsentRequest>(&cfg, &mut exported);
    export_dto::<AcceptedText>(&cfg, &mut exported);
    export_dto::<ClaimConsentsRequest>(&cfg, &mut exported);
    export_dto::<ClaimConsentsResponse>(&cfg, &mut exported);
    export_dto::<ConsentAsk>(&cfg, &mut exported);
    export_dto::<ConsentEntry>(&cfg, &mut exported);
    export_dto::<ConsentFrom>(&cfg, &mut exported);
    export_dto::<ConsentHistoryResponse>(&cfg, &mut exported);
    export_dto::<ConsentReason>(&cfg, &mut exported);
    export_dto::<ConsentText>(&cfg, &mut exported);
    export_dto::<ConsentsDueResponse>(&cfg, &mut exported);
    export_dto::<EarlyConsentRequest>(&cfg, &mut exported);
    export_dto::<EarlyConsentResponse>(&cfg, &mut exported);
    export_dto::<WithdrawConsentRequest>(&cfg, &mut exported);
    export_dto::<WithdrawConsentResponse>(&cfg, &mut exported);

    // erasure.rs
    export_dto::<CancelErasureRequest>(&cfg, &mut exported);
    export_dto::<ErasureStatusResponse>(&cfg, &mut exported);
    export_dto::<ExportedConsent>(&cfg, &mut exported);
    export_dto::<ExportedContact>(&cfg, &mut exported);
    export_dto::<ExportedExternalIdentity>(&cfg, &mut exported);
    export_dto::<ExportedMembership>(&cfg, &mut exported);
    export_dto::<ExportedPasskey>(&cfg, &mut exported);
    export_dto::<ExportedProfile>(&cfg, &mut exported);
    export_dto::<ExportedSession>(&cfg, &mut exported);
    export_dto::<PersonalDataExportResponse>(&cfg, &mut exported);
    export_dto::<RequestErasureRequest>(&cfg, &mut exported);

    // external.rs
    export_dto::<OAuthCallbackRequest>(&cfg, &mut exported);
    export_dto::<OAuthCallbackResponse>(&cfg, &mut exported);
    export_dto::<OAuthFormPostRequest>(&cfg, &mut exported);
    export_dto::<OAuthLinkResponse>(&cfg, &mut exported);
    export_dto::<OAuthLoginResponse>(&cfg, &mut exported);
    export_dto::<OAuthStartRequest>(&cfg, &mut exported);
    export_dto::<OAuthStartResponse>(&cfg, &mut exported);
    export_dto::<TelegramAuthRequest>(&cfg, &mut exported);

    // invitations.rs
    export_dto::<AcceptInvitationRequest>(&cfg, &mut exported);
    export_dto::<AcceptInvitationResponse>(&cfg, &mut exported);
    export_dto::<CreateInvitationRequest>(&cfg, &mut exported);
    export_dto::<InspectInvitationRequest>(&cfg, &mut exported);
    export_dto::<InvitationInspectResponse>(&cfg, &mut exported);
    export_dto::<InvitationListResponse>(&cfg, &mut exported);
    export_dto::<InvitationResponse>(&cfg, &mut exported);
    export_dto::<RenewInvitationRequest>(&cfg, &mut exported);
    export_dto::<SaveRegistrationRequest>(&cfg, &mut exported);

    // mail.rs
    export_dto::<EmailOtpStartRequest>(&cfg, &mut exported);
    export_dto::<EmailOtpStartResponse>(&cfg, &mut exported);
    export_dto::<EmailOtpVerifyRequest>(&cfg, &mut exported);
    export_dto::<EmailOtpVerifyResponse>(&cfg, &mut exported);

    // members.rs
    export_dto::<MemberCardResponse>(&cfg, &mut exported);
    export_dto::<MemberListResponse>(&cfg, &mut exported);
    export_dto::<MemberRoleResponse>(&cfg, &mut exported);
    export_dto::<OnboardMemberRequest>(&cfg, &mut exported);
    export_dto::<OnboardMemberResponse>(&cfg, &mut exported);
    export_dto::<RecoverMemberContactRequest>(&cfg, &mut exported);
    export_dto::<RecoverMemberContactResponse>(&cfg, &mut exported);

    // merges.rs
    export_dto::<ExecuteMergeRequest>(&cfg, &mut exported);
    export_dto::<ExecuteSeparationRequest>(&cfg, &mut exported);
    export_dto::<MergeConfirmFrom>(&cfg, &mut exported);
    export_dto::<MergeConfirmationCode>(&cfg, &mut exported);
    export_dto::<MergeConfirmationRequest>(&cfg, &mut exported);
    export_dto::<MergeConfirmationResponse>(&cfg, &mut exported);
    export_dto::<MergeHistoryEntry>(&cfg, &mut exported);
    export_dto::<MergeHistoryResponse>(&cfg, &mut exported);
    export_dto::<MergeNarrowedEntry>(&cfg, &mut exported);
    export_dto::<MergePlanResponse>(&cfg, &mut exported);
    export_dto::<MergeResponse>(&cfg, &mut exported);
    export_dto::<MergeStayedEntry>(&cfg, &mut exported);
    export_dto::<PlanMergeRequest>(&cfg, &mut exported);
    export_dto::<SeparationPlanResponse>(&cfg, &mut exported);
    export_dto::<SeparationResponse>(&cfg, &mut exported);

    // older_sessions.rs
    export_dto::<ExchangeSessionRequest>(&cfg, &mut exported);

    // own_names.rs
    export_dto::<OwnNameStartRequest>(&cfg, &mut exported);
    export_dto::<OwnNameStartResponse>(&cfg, &mut exported);

    // passkeys.rs
    export_dto::<PasskeyAuthFinishRequest>(&cfg, &mut exported);
    export_dto::<PasskeyAuthStartRequest>(&cfg, &mut exported);
    export_dto::<PasskeyAuthStartResponse>(&cfg, &mut exported);
    export_dto::<PasskeyRegisterFinishRequest>(&cfg, &mut exported);
    export_dto::<PasskeyRegisterFinishResponse>(&cfg, &mut exported);
    export_dto::<PasskeyRegisterStartRequest>(&cfg, &mut exported);
    export_dto::<PasskeyRegisterStartResponse>(&cfg, &mut exported);

    // phone.rs
    export_dto::<PhoneCodeStartRequest>(&cfg, &mut exported);
    export_dto::<PhoneCodeStartResponse>(&cfg, &mut exported);
    export_dto::<PhoneCodeVerifyRequest>(&cfg, &mut exported);
    export_dto::<PhoneCodeVerifyResponse>(&cfg, &mut exported);
    export_dto::<PhoneCodeVerifySuccess>(&cfg, &mut exported);

    // recovery.rs
    export_dto::<AddContactRequest>(&cfg, &mut exported);
    export_dto::<ContactResponse>(&cfg, &mut exported);
    export_dto::<RecoveryPasswordRequest>(&cfg, &mut exported);
    export_dto::<RemovalScheduledResponse>(&cfg, &mut exported);

    // roles.rs
    export_dto::<AssignRoleRequest>(&cfg, &mut exported);
    export_dto::<CanAnswer>(&cfg, &mut exported);
    export_dto::<CanQuestion>(&cfg, &mut exported);
    export_dto::<CanRequest>(&cfg, &mut exported);
    export_dto::<CanResponse>(&cfg, &mut exported);
    export_dto::<CreateRoleRequest>(&cfg, &mut exported);
    export_dto::<CreatedIdResponse>(&cfg, &mut exported);
    export_dto::<EditRoleRequest>(&cfg, &mut exported);
    export_dto::<PersonalEffectDto>(&cfg, &mut exported);
    export_dto::<RightsResponse>(&cfg, &mut exported);
    export_dto::<RoleItem>(&cfg, &mut exported);
    export_dto::<RolesListResponse>(&cfg, &mut exported);
    export_dto::<SetPersonalPermissionRequest>(&cfg, &mut exported);

    // screen_pins.rs
    export_dto::<ScreenPinResponse>(&cfg, &mut exported);
    export_dto::<SetScreenPinRequest>(&cfg, &mut exported);
    export_dto::<UnlockScreenRequest>(&cfg, &mut exported);

    // second_factor.rs
    export_dto::<MfaCompleteRequest>(&cfg, &mut exported);
    export_dto::<MfaEmailStartRequest>(&cfg, &mut exported);
    export_dto::<MfaEmailStartResponse>(&cfg, &mut exported);
    export_dto::<RecoveryCodeVerifyRequest>(&cfg, &mut exported);
    export_dto::<RecoveryCodeVerifyResponse>(&cfg, &mut exported);
    export_dto::<TotpConfirmRequest>(&cfg, &mut exported);
    export_dto::<TotpEnrollResponse>(&cfg, &mut exported);
    export_dto::<TotpVerifyRequest>(&cfg, &mut exported);
    export_dto::<TotpVerifyResponse>(&cfg, &mut exported);

    // services.rs
    export_dto::<AddServiceRequest>(&cfg, &mut exported);
    export_dto::<IssueKeyRequest>(&cfg, &mut exported);
    export_dto::<IssuedKeyResponse>(&cfg, &mut exported);
    export_dto::<KeyView>(&cfg, &mut exported);
    export_dto::<ReplaceKeyRequest>(&cfg, &mut exported);
    export_dto::<ServiceTokenRequest>(&cfg, &mut exported);
    export_dto::<ServiceTokenResponse>(&cfg, &mut exported);
    export_dto::<ServiceView>(&cfg, &mut exported);

    // sessions.rs
    export_dto::<LogoutRequest>(&cfg, &mut exported);
    export_dto::<LogoutResponse>(&cfg, &mut exported);
    export_dto::<MePerson>(&cfg, &mut exported);
    export_dto::<MeResponse>(&cfg, &mut exported);
    export_dto::<RefreshRequest>(&cfg, &mut exported);
    export_dto::<RefreshResponse>(&cfg, &mut exported);
    export_dto::<SessionLine>(&cfg, &mut exported);
    export_dto::<SessionsResponse>(&cfg, &mut exported);
    export_dto::<UnlockRequest>(&cfg, &mut exported);

    // sign_in.rs
    export_dto::<AddressProofRequiredResponse>(&cfg, &mut exported);
    export_dto::<LoginCodeRequest>(&cfg, &mut exported);
    export_dto::<LoginRequest>(&cfg, &mut exported);
    export_dto::<LoginResponse>(&cfg, &mut exported);
    export_dto::<MfaChallengeResponse>(&cfg, &mut exported);
    export_dto::<MfaEnrollmentRequiredResponse>(&cfg, &mut exported);
    export_dto::<MfaRequiredResponse>(&cfg, &mut exported);
    export_dto::<SignInMethodsResponse>(&cfg, &mut exported);

    // sign_in_methods.rs
    export_dto::<AccountSignInMethodsResponse>(&cfg, &mut exported);
    export_dto::<ExternalAccountMethod>(&cfg, &mut exported);
    export_dto::<PasskeyMethod>(&cfg, &mut exported);
    export_dto::<TotpMethod>(&cfg, &mut exported);

    // system.rs
    export_dto::<ErrorResponse>(&cfg, &mut exported);
    export_dto::<HealthResponse>(&cfg, &mut exported);
    export_dto::<ReadyResponse>(&cfg, &mut exported);

    // trusted_places.rs
    export_dto::<AddTrustedNetworkRequest>(&cfg, &mut exported);
    export_dto::<RegisterTrustedComputerRequest>(&cfg, &mut exported);
    export_dto::<SetOnlyFromTrustedRequest>(&cfg, &mut exported);
    export_dto::<TrustedComputerIssuedResponse>(&cfg, &mut exported);
    export_dto::<TrustedComputerResponse>(&cfg, &mut exported);
    export_dto::<TrustedNetworkResponse>(&cfg, &mut exported);
    export_dto::<TrustedPlacesResponse>(&cfg, &mut exported);

    // work.rs
    export_dto::<AcceptResultRequest>(&cfg, &mut exported);
    export_dto::<AddAgentRequest>(&cfg, &mut exported);
    export_dto::<AgentView>(&cfg, &mut exported);
    export_dto::<AsAgent>(&cfg, &mut exported);
    export_dto::<ChangedResponse>(&cfg, &mut exported);
    export_dto::<CheckWorkRequest>(&cfg, &mut exported);
    export_dto::<DelegateRequest>(&cfg, &mut exported);
    export_dto::<DelegationEnd>(&cfg, &mut exported);
    export_dto::<DelegationView>(&cfg, &mut exported);
    export_dto::<ReceiptView>(&cfg, &mut exported);
    export_dto::<ReceiptsQuery>(&cfg, &mut exported);
    export_dto::<ReceiptsResponse>(&cfg, &mut exported);
    export_dto::<RevokeDelegationRequest>(&cfg, &mut exported);
    export_dto::<WorkRefusedResponse>(&cfg, &mut exported);
    export_dto::<WorkState>(&cfg, &mut exported);
    export_dto::<WorkSubject>(&cfg, &mut exported);

    exported
}

/// Every `pub struct` / `pub enum` declared in `crates/oxi-auth-core/src/dto/*.rs`.
fn declared_dto_types() -> BTreeSet<String> {
    let dto_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/dto");
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(&dto_dir).expect("read src/dto") {
        let path = entry.expect("dto entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let source = fs::read_to_string(&path).expect("read dto source");
        for line in source.lines() {
            let trimmed = line.trim_start();
            let rest = trimmed
                .strip_prefix("pub struct ")
                .or_else(|| trimmed.strip_prefix("pub enum "));
            if let Some(rest) = rest {
                let ident: String = rest
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                    .collect();
                if !ident.is_empty() {
                    names.insert(ident);
                }
            }
        }
    }
    names
}

fn collect_ts_files(root: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    collect_recursive(root, root, &mut files);
    files
}

fn collect_recursive(root: &Path, current: &Path, files: &mut BTreeMap<String, String>) {
    for entry in fs::read_dir(current).expect("read export dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_recursive(root, &path, files);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("ts") {
            let rel = path
                .strip_prefix(root)
                .expect("relative path")
                .to_string_lossy()
                .replace('\\', "/");
            let content = fs::read_to_string(&path).expect("read generated ts");
            files.insert(rel, content);
        }
    }
}

/// Strip comments and string literals, then check whether `ident` appears as a standalone identifier.
fn contains_typescript_ident(source: &str, ident: &str) -> bool {
    let bytes = source.as_bytes();
    let mut cleaned = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            cleaned.push(' ');
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            cleaned.push(' ');
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            i = (i + 1).min(bytes.len());
            cleaned.push(' ');
            continue;
        }
        cleaned.push(bytes[i] as char);
        i += 1;
    }

    cleaned
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'))
        .any(|token| token == ident)
}

/// Normalize a relative path (`a/b/../c.ts` -> `a/c.ts`) without touching the filesystem.
fn normalize_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                parts
                    .pop()
                    .unwrap_or_else(|| panic!("import escapes export root: {}", path.display()));
            }
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => {
                panic!("unexpected absolute import path: {}", path.display());
            }
        }
    }
    parts.join("/")
}

/// Parse `import type { Foo, Bar } from "./path";` lines into `(symbols, specifier)`.
fn parse_imports(source: &str) -> Vec<(Vec<String>, String)> {
    let mut imports = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("import ") {
            continue;
        }
        let (_, after_from) = trimmed
            .split_once(" from ")
            .unwrap_or_else(|| panic!("unrecognized import line: {trimmed}"));
        let specifier = after_from
            .trim()
            .trim_end_matches(';')
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_owned();
        let mut symbols = Vec::new();
        if let Some((_, inside)) = trimmed.split_once('{')
            && let Some((list, _)) = inside.split_once('}')
        {
            for item in list.split(',') {
                let name = item.split_whitespace().next().unwrap_or_default();
                if !name.is_empty() {
                    symbols.push(name.to_owned());
                }
            }
        }
        imports.push((symbols, specifier));
    }
    imports
}

const EXPECTED_FILES: &[&str] = &[
    "AcceptConsentRequest.ts",
    "AcceptInvitationRequest.ts",
    "AcceptInvitationResponse.ts",
    "AcceptResultRequest.ts",
    "AcceptedText.ts",
    "AccountSignInMethodsResponse.ts",
    "AddAgentRequest.ts",
    "AddContactRequest.ts",
    "AddServiceRequest.ts",
    "AddTrustedNetworkRequest.ts",
    "AddressProofRequiredResponse.ts",
    "AgentView.ts",
    "AsAgent.ts",
    "AssignRoleRequest.ts",
    "AuditEntryView.ts",
    "AuditExportQuery.ts",
    "AuditListQuery.ts",
    "AuditPageResponse.ts",
    "CanAnswer.ts",
    "CanQuestion.ts",
    "CanRequest.ts",
    "CanResponse.ts",
    "CancelErasureRequest.ts",
    "ChangedResponse.ts",
    "CheckWorkRequest.ts",
    "ClaimConsentsRequest.ts",
    "ClaimConsentsResponse.ts",
    "ClientKind.ts",
    "ConsentAsk.ts",
    "ConsentEntry.ts",
    "ConsentFrom.ts",
    "ConsentHistoryResponse.ts",
    "ConsentReason.ts",
    "ConsentText.ts",
    "ConsentsDueResponse.ts",
    "ContactKind.ts",
    "ContactResponse.ts",
    "CreateInvitationRequest.ts",
    "CreateRoleRequest.ts",
    "CreatedIdResponse.ts",
    "DelegateRequest.ts",
    "DelegationEnd.ts",
    "DelegationView.ts",
    "EarlyConsentRequest.ts",
    "EarlyConsentResponse.ts",
    "EditRoleRequest.ts",
    "EmailOtpPurpose.ts",
    "EmailOtpStartRequest.ts",
    "EmailOtpStartResponse.ts",
    "EmailOtpVerifyRequest.ts",
    "EmailOtpVerifyResponse.ts",
    "ErasureJurisdiction.ts",
    "ErasureStatusResponse.ts",
    "ErrorResponse.ts",
    "ExchangeSessionRequest.ts",
    "ExecuteMergeRequest.ts",
    "ExecuteSeparationRequest.ts",
    "ExportedConsent.ts",
    "ExportedContact.ts",
    "ExportedExternalIdentity.ts",
    "ExportedMembership.ts",
    "ExportedPasskey.ts",
    "ExportedProfile.ts",
    "ExportedSession.ts",
    "ExternalAccountMethod.ts",
    "FirstStep.ts",
    "HealthResponse.ts",
    "InspectInvitationRequest.ts",
    "InvitationInspectResponse.ts",
    "InvitationListResponse.ts",
    "InvitationResponse.ts",
    "IssueKeyRequest.ts",
    "IssuedKeyResponse.ts",
    "KeyView.ts",
    "LoginCodeRequest.ts",
    "LoginRequest.ts",
    "LoginResponse.ts",
    "LogoutRequest.ts",
    "LogoutResponse.ts",
    "MePerson.ts",
    "MeResponse.ts",
    "MemberCardResponse.ts",
    "MemberListResponse.ts",
    "MemberRoleResponse.ts",
    "MergeConfirmFrom.ts",
    "MergeConfirmationCode.ts",
    "MergeConfirmationRequest.ts",
    "MergeConfirmationResponse.ts",
    "MergeHistoryEntry.ts",
    "MergeHistoryResponse.ts",
    "MergeNarrowedEntry.ts",
    "MergePlanResponse.ts",
    "MergeResponse.ts",
    "MergeStayedEntry.ts",
    "MfaChallengeResponse.ts",
    "MfaCompleteRequest.ts",
    "MfaEmailStartRequest.ts",
    "MfaEmailStartResponse.ts",
    "MfaEnrollmentRequiredResponse.ts",
    "MfaRequiredResponse.ts",
    "OAuthCallbackRequest.ts",
    "OAuthCallbackResponse.ts",
    "OAuthFormPostRequest.ts",
    "OAuthLinkResponse.ts",
    "OAuthLoginResponse.ts",
    "OAuthProviderKind.ts",
    "OAuthStartRequest.ts",
    "OAuthStartResponse.ts",
    "OnboardMemberRequest.ts",
    "OnboardMemberResponse.ts",
    "OwnNameStartRequest.ts",
    "OwnNameStartResponse.ts",
    "PasskeyAuthFinishRequest.ts",
    "PasskeyAuthStartRequest.ts",
    "PasskeyAuthStartResponse.ts",
    "PasskeyMethod.ts",
    "PasskeyRegisterFinishRequest.ts",
    "PasskeyRegisterFinishResponse.ts",
    "PasskeyRegisterStartRequest.ts",
    "PasskeyRegisterStartResponse.ts",
    "PersonalDataExportResponse.ts",
    "PersonalEffectDto.ts",
    "PhoneCodeStartRequest.ts",
    "PhoneCodeStartResponse.ts",
    "PhoneCodeVerifyRequest.ts",
    "PhoneCodeVerifyResponse.ts",
    "PhoneCodeVerifySuccess.ts",
    "PlanMergeRequest.ts",
    "PrincipalKind.ts",
    "ReadyResponse.ts",
    "ReceiptView.ts",
    "ReceiptsQuery.ts",
    "ReceiptsResponse.ts",
    "RecentAddition.ts",
    "RecoverMemberContactRequest.ts",
    "RecoverMemberContactResponse.ts",
    "RecoveryCodeVerifyRequest.ts",
    "RecoveryCodeVerifyResponse.ts",
    "RecoveryPasswordRequest.ts",
    "RefreshRequest.ts",
    "RefreshResponse.ts",
    "RegisterTrustedComputerRequest.ts",
    "RemovalScheduledResponse.ts",
    "RenewInvitationRequest.ts",
    "ReplaceKeyRequest.ts",
    "RequestErasureRequest.ts",
    "RevokeDelegationRequest.ts",
    "RightsResponse.ts",
    "RoleItem.ts",
    "RolesListResponse.ts",
    "SaveRegistrationRequest.ts",
    "ScreenPinResponse.ts",
    "SeparationPlanResponse.ts",
    "SeparationResponse.ts",
    "ServiceTokenRequest.ts",
    "ServiceTokenResponse.ts",
    "ServiceView.ts",
    "SessionLine.ts",
    "SessionsResponse.ts",
    "SetOnlyFromTrustedRequest.ts",
    "SetPersonalPermissionRequest.ts",
    "SetScreenPinRequest.ts",
    "SignInMethodsResponse.ts",
    "SuggestedName.ts",
    "TelegramAuthRequest.ts",
    "TotpConfirmRequest.ts",
    "TotpEnrollResponse.ts",
    "TotpMethod.ts",
    "TotpVerifyRequest.ts",
    "TotpVerifyResponse.ts",
    "TrustedComputerIssuedResponse.ts",
    "TrustedComputerResponse.ts",
    "TrustedNetworkResponse.ts",
    "TrustedPlaceRule.ts",
    "TrustedPlacesResponse.ts",
    "UnlockRequest.ts",
    "UnlockScreenRequest.ts",
    "WithdrawConsentRequest.ts",
    "WithdrawConsentResponse.ts",
    "WorkRefusedResponse.ts",
    "WorkState.ts",
    "WorkSubject.ts",
    "serde_json/JsonValue.ts",
];

#[test]
fn exported_ts_dtos_are_complete_deterministic_import_valid_and_free_of_any() {
    let first_dir = TempDir::new("first");
    let exported = export_all_dtos(first_dir.path());

    // 1. Every `pub struct` / `pub enum` in `src/dto/*.rs` is exported with `TS + ToSchema + Debug`.
    let declared = declared_dto_types();
    assert_eq!(
        exported, declared,
        "mismatch between src/dto declarations and exported TS DTOs"
    );

    // 2. The full set of generated `.ts` files (DTOs + transitive dependencies) is stable.
    let files = collect_ts_files(first_dir.path());
    let actual_files: Vec<&str> = files.keys().map(String::as_str).collect();
    assert_eq!(
        actual_files, EXPECTED_FILES,
        "exported .ts file list changed; update EXPECTED_FILES only after reviewing the contract"
    );

    // 3. Zero `any` and zero `bigint` in any generated `.ts` file, and every import resolves to
    //    an exported file.
    for (rel_path, content) in &files {
        assert!(
            !contains_typescript_ident(content, "any"),
            "generated TypeScript file `{rel_path}` contains forbidden `any`:\n{content}"
        );
        assert!(
            !contains_typescript_ident(content, "bigint"),
            "generated TypeScript file `{rel_path}` contains forbidden `bigint` (JSON uses `number`):\n{content}"
        );

        let parent = Path::new(rel_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        for (symbols, specifier) in parse_imports(content) {
            assert!(
                specifier.starts_with("./") || specifier.starts_with("../"),
                "non-relative import `{specifier}` in `{rel_path}`"
            );
            let target_rel = if specifier.ends_with(".ts") {
                normalize_rel_path(&parent.join(&specifier))
            } else {
                normalize_rel_path(&parent.join(format!("{specifier}.ts")))
            };
            let target_content = files.get(&target_rel).unwrap_or_else(|| {
                panic!("broken import `{specifier}` (resolved `{target_rel}`) in `{rel_path}`")
            });
            for symbol in symbols {
                let exported_decl = target_content.contains(&format!("export type {symbol}"))
                    || target_content.contains(&format!("export interface {symbol}"))
                    || target_content.contains(&format!("export enum {symbol}"));
                assert!(
                    exported_decl,
                    "imported symbol `{symbol}` not exported by `{target_rel}` (imported from `{rel_path}`)"
                );
            }
        }
    }

    // 4. Verify JSON numeric fields (`number`, not `bigint`) and optional defaulted fields (`?:`).
    assert!(
        files["LoginResponse.ts"].contains("expires_in_secs: number"),
        "LoginResponse.ts:\n{}",
        files["LoginResponse.ts"]
    );
    assert!(
        files["PhoneCodeStartResponse.ts"].contains("expires_in_secs: number"),
        "PhoneCodeStartResponse.ts:\n{}",
        files["PhoneCodeStartResponse.ts"]
    );
    assert!(
        files["LogoutResponse.ts"].contains("revoked_sessions: number"),
        "LogoutResponse.ts:\n{}",
        files["LogoutResponse.ts"]
    );
    assert!(
        files["TotpVerifyResponse.ts"].contains("accepted_step: number")
            && files["TotpVerifyResponse.ts"].contains("credential_version: number"),
        "TotpVerifyResponse.ts:\n{}",
        files["TotpVerifyResponse.ts"]
    );
    assert!(
        files["OwnNameStartResponse.ts"].contains("expires_in_secs: number"),
        "OwnNameStartResponse.ts:\n{}",
        files["OwnNameStartResponse.ts"]
    );
    for (file, expected_snippets) in [
        ("OwnNameStartRequest.ts", &["language?:"][..]),
        ("OwnNameStartResponse.ts", &["masked_email?:"][..]),
        (
            "RefreshRequest.ts",
            &["refresh_token?:", "issue_id_token?: boolean"][..],
        ),
        (
            "UnlockRequest.ts",
            &["refresh_token?:", "issue_id_token?: boolean"][..],
        ),
        ("ExternalAccountMethod.ts", &["leaves_at?:"][..]),
        ("PasskeyMethod.ts", &["last_used_at?:"][..]),
        (
            "LoginRequest.ts",
            &[
                "client_id?:",
                "client?: ClientKind",
                "issue_id_token?: boolean",
                "nonce?:",
            ][..],
        ),
        (
            "OAuthStartRequest.ts",
            &[
                "link_current_user?: boolean",
                "invite_token?:",
                "new_person?: boolean",
                "client?: ClientKind",
            ][..],
        ),
        ("OAuthCallbackRequest.ts", &["invite_token?:"][..]),
        (
            "PasskeyRegisterStartRequest.ts",
            &["username?:", "display_name?:"][..],
        ),
        ("PasskeyAuthStartRequest.ts", &["client?: ClientKind"][..]),
        (
            "MfaCompleteRequest.ts",
            &[
                "code?:",
                "recovery_code?:",
                "password?:",
                "email_challenge_id?:",
                "email_code?:",
            ][..],
        ),
        ("AcceptResultRequest.ts", &["parent?:", "as_agent?:"][..]),
        ("CheckWorkRequest.ts", &["as_agent?:"][..]),
        ("RevokeDelegationRequest.ts", &["as_agent?:"][..]),
        ("WorkRefusedResponse.ts", &["last?: WorkState"][..]),
        (
            "EmailOtpStartRequest.ts",
            &[
                "email?: string | null",
                "contact_id?: string | null",
                "language?: string | null",
            ][..],
        ),
        (
            "PlanMergeRequest.ts",
            &["second_access_token?: string | null"][..],
        ),
        (
            "MergeConfirmationRequest.ts",
            &[
                "second_access_token?: string | null",
                "language?: string | null",
            ][..],
        ),
        (
            "ExecuteMergeRequest.ts",
            &["second_access_token?: string | null"][..],
        ),
        ("MfaEmailStartRequest.ts", &["language?: string | null"][..]),
        (
            "CreateInvitationRequest.ts",
            &[
                "locale?:",
                "display_name?:",
                "requires_second_factor?: boolean",
                "expires_in_secs?:",
                "expires_at?:",
            ][..],
        ),
        (
            "AcceptInvitationRequest.ts",
            &[
                "password?:",
                "display_name?:",
                "locale?:",
                "client?: ClientKind",
                "issue_id_token?: boolean",
            ][..],
        ),
        (
            "OnboardMemberRequest.ts",
            &[
                "display_name?:",
                "locale?:",
                "role_id?:",
                "requires_second_factor?: boolean",
            ][..],
        ),
        (
            "RecoverMemberContactResponse.ts",
            &["expires_in_secs: number"][..],
        ),
        (
            "CancelErasureRequest.ts",
            &[
                "tenant_id?:",
                "identifier?:",
                "password?:",
                "totp_code?:",
                "recovery_code?:",
            ][..],
        ),
        (
            "PersonalDataExportResponse.ts",
            &["open_erasure?: ErasureStatusResponse"][..],
        ),
        (
            "PhoneCodeStartRequest.ts",
            &["phone?:", "contact_id?:", "purpose?:", "language?:"][..],
        ),
        (
            "PhoneCodeVerifyRequest.ts",
            &[
                "purpose?:",
                "client_id?:",
                "client?: ClientKind",
                "issue_id_token?: boolean",
                "nonce?:",
            ][..],
        ),
        (
            "PhoneCodeVerifyResponse.ts",
            &[
                "contact_id?:",
                "address_proof?:",
                "existing_account?:",
                "recovery_token?:",
                "recent_additions?:",
            ][..],
        ),
        (
            "PhoneCodeVerifySuccess.ts",
            &["LoginResponse | PhoneCodeVerifyResponse"][..],
        ),
    ] {
        let content = &files[file];
        for snippet in expected_snippets {
            assert!(
                content.contains(snippet),
                "expected `{snippet}` in `{file}`, got:\n{content}"
            );
        }
    }

    // 5. Deterministic output across repeated clean exports.
    let second_dir = TempDir::new("second");
    export_all_dtos(second_dir.path());
    let second_files = collect_ts_files(second_dir.path());
    assert_eq!(files, second_files, "ts-rs export is not deterministic");
}

#[test]
fn exported_ts_jwks_types_cover_okp_and_rfc9964_akp_without_any() {
    use oxi_auth_core::jwt::{AkpJwk, JwkSet, OkpJwk, PublicJwk};

    let dir = TempDir::new("jwks");
    let cfg = Config::new()
        .with_large_int("number")
        .with_out_dir(dir.path());
    let mut exported = BTreeSet::new();
    export_dto::<OkpJwk>(&cfg, &mut exported);
    export_dto::<AkpJwk>(&cfg, &mut exported);
    export_dto::<PublicJwk>(&cfg, &mut exported);
    export_dto::<JwkSet>(&cfg, &mut exported);

    let files = collect_ts_files(dir.path());
    let names: Vec<&str> = files.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        ["AkpJwk.ts", "JwkSet.ts", "OkpJwk.ts", "PublicJwk.ts"]
    );
    for (rel_path, content) in &files {
        assert!(
            !contains_typescript_ident(content, "any"),
            "JWKS TS file `{rel_path}` contains `any`:\n{content}"
        );
        assert!(
            !contains_typescript_ident(content, "bigint"),
            "JWKS TS file `{rel_path}` contains `bigint`:\n{content}"
        );
    }
    assert!(
        files["AkpJwk.ts"].contains("pub: string") && files["AkpJwk.ts"].contains("use: string"),
        "AkpJwk.ts:\n{}",
        files["AkpJwk.ts"]
    );
    assert!(
        files["PublicJwk.ts"].contains("OkpJwk | AkpJwk"),
        "PublicJwk.ts:\n{}",
        files["PublicJwk.ts"]
    );
    assert!(
        files["JwkSet.ts"].contains("Array<PublicJwk>"),
        "JwkSet.ts:\n{}",
        files["JwkSet.ts"]
    );
}
