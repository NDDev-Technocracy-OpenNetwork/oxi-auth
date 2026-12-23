//! HTTP request and response DTOs, one file per room.

mod audit;
mod consents;
mod erasure;
mod external;
mod invitations;
mod mail;
mod members;
mod merges;
mod older_sessions;
mod own_names;
mod passkeys;
mod phone;
mod recovery;
mod roles;
mod screen_pins;
mod second_factor;
mod services;
mod sessions;
mod sign_in;
mod sign_in_methods;
mod system;
mod trusted_places;
mod work;

pub use audit::{AuditEntryView, AuditExportQuery, AuditListQuery, AuditPageResponse};
pub use consents::{
    AcceptConsentRequest, AcceptedText, ClaimConsentsRequest, ClaimConsentsResponse, ConsentAsk,
    ConsentEntry, ConsentFrom, ConsentHistoryResponse, ConsentReason, ConsentText,
    ConsentsDueResponse, EarlyConsentRequest, EarlyConsentResponse, WithdrawConsentRequest,
    WithdrawConsentResponse,
};
pub use erasure::{
    CancelErasureRequest, ErasureStatusResponse, ExportedConsent, ExportedContact,
    ExportedExternalIdentity, ExportedMembership, ExportedPasskey, ExportedProfile,
    ExportedSession, MAX_EXPORT_ITEMS, PersonalDataExportResponse, RequestErasureRequest,
};
pub use external::{
    OAuthCallbackRequest, OAuthCallbackResponse, OAuthFormPostRequest, OAuthLinkResponse,
    OAuthLoginResponse, OAuthStartRequest, OAuthStartResponse, TelegramAuthRequest,
};
pub use invitations::{
    AcceptInvitationRequest, AcceptInvitationResponse, CreateInvitationRequest,
    InspectInvitationRequest, InvitationInspectResponse, InvitationListResponse,
    InvitationResponse, RenewInvitationRequest, SaveRegistrationRequest,
};
pub use mail::{
    EmailOtpStartRequest, EmailOtpStartResponse, EmailOtpVerifyRequest, EmailOtpVerifyResponse,
};
pub use members::{
    MemberCardResponse, MemberListResponse, MemberRoleResponse, OnboardMemberRequest,
    OnboardMemberResponse, RecoverMemberContactRequest, RecoverMemberContactResponse,
};
pub use merges::{
    ExecuteMergeRequest, ExecuteSeparationRequest, MergeConfirmFrom, MergeConfirmationCode,
    MergeConfirmationRequest, MergeConfirmationResponse, MergeHistoryEntry, MergeHistoryResponse,
    MergeNarrowedEntry, MergePlanResponse, MergeResponse, MergeStayedEntry, PlanMergeRequest,
    SeparationPlanResponse, SeparationResponse,
};
pub use older_sessions::ExchangeSessionRequest;
pub use own_names::{OwnNameStartRequest, OwnNameStartResponse};
pub use passkeys::{
    PasskeyAuthFinishRequest, PasskeyAuthStartRequest, PasskeyAuthStartResponse,
    PasskeyRegisterFinishRequest, PasskeyRegisterFinishResponse, PasskeyRegisterStartRequest,
    PasskeyRegisterStartResponse,
};
pub use phone::{
    PhoneCodeStartRequest, PhoneCodeStartResponse, PhoneCodeVerifyRequest, PhoneCodeVerifyResponse,
    PhoneCodeVerifySuccess,
};
pub use recovery::{
    AddContactRequest, ContactResponse, RecoveryPasswordRequest, RemovalScheduledResponse,
};
pub use roles::{
    AssignRoleRequest, CanAnswer, CanQuestion, CanRequest, CanResponse, CreateRoleRequest,
    CreatedIdResponse, EditRoleRequest, MAX_CAN_QUESTIONS, PersonalEffectDto, RightsResponse,
    RoleItem, RolesListResponse, SetPersonalPermissionRequest,
};
pub use screen_pins::{ScreenPinResponse, SetScreenPinRequest, UnlockScreenRequest};
pub use second_factor::{
    MfaCompleteRequest, MfaEmailStartRequest, MfaEmailStartResponse, RecoveryCodeVerifyRequest,
    RecoveryCodeVerifyResponse, TotpConfirmRequest, TotpEnrollResponse, TotpVerifyRequest,
    TotpVerifyResponse,
};
pub use services::{
    AddServiceRequest, IssueKeyRequest, IssuedKeyResponse, KeyView, ReplaceKeyRequest,
    ServiceTokenRequest, ServiceTokenResponse, ServiceView,
};
pub use sessions::{
    LogoutRequest, LogoutResponse, MePerson, MeResponse, RefreshRequest, RefreshResponse,
    SessionLine, SessionsResponse, UnlockRequest,
};
pub use sign_in::{
    AddressProofRequiredResponse, LoginCodeRequest, LoginRequest, LoginResponse,
    MfaChallengeResponse, MfaEnrollmentRequiredResponse, MfaRequiredResponse,
    SignInMethodsResponse,
};
pub use sign_in_methods::{
    AccountSignInMethodsResponse, ExternalAccountMethod, PasskeyMethod, TotpMethod,
};
pub use system::{ErrorResponse, HealthResponse, ReadyResponse};
pub use trusted_places::{
    AddTrustedNetworkRequest, RegisterTrustedComputerRequest, SetOnlyFromTrustedRequest,
    TrustedComputerIssuedResponse, TrustedComputerResponse, TrustedNetworkResponse,
    TrustedPlacesResponse,
};
pub use work::{
    AcceptResultRequest, AddAgentRequest, AgentView, AsAgent, ChangedResponse, CheckWorkRequest,
    DelegateRequest, DelegationEnd, DelegationView, ReceiptView, ReceiptsQuery, ReceiptsResponse,
    RevokeDelegationRequest, WorkRefusedResponse, WorkState, WorkSubject,
};
