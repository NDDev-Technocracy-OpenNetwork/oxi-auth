//! What a project may print by accident. Personal data and secrets are not in it.

use std::fmt::Debug;

use chrono::Utc;
use oxi_auth_core::address_code::{
    AddressCodePolicy, AddressCodeStartRecord, PendingAddressCodeMail, StartAddressCodeRequest,
    StartedAddressCode, VerifiedAddressCode, VerifyAddressCodeRequest,
};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::contact::{ContactKind, Email};
use oxi_auth_core::dpop::{DpopCheck, VerifiedDpopProof};
use oxi_auth_core::dto::{
    AcceptInvitationRequest, AcceptInvitationResponse, AddContactRequest,
    AddressProofRequiredResponse, CanQuestion, CanRequest, CancelErasureRequest,
    ClaimConsentsRequest, ContactResponse, CreateInvitationRequest, EarlyConsentRequest,
    EarlyConsentResponse, EmailOtpStartRequest, EmailOtpStartResponse, EmailOtpVerifyRequest,
    EmailOtpVerifyResponse, ExchangeSessionRequest, ExecuteMergeRequest, ExportedContact,
    ExportedExternalIdentity, ExportedPasskey, ExportedProfile, InspectInvitationRequest,
    InvitationInspectResponse, InvitationResponse, IssuedKeyResponse, KeyView, LoginCodeRequest,
    LoginResponse, MePerson, MemberCardResponse, MergeConfirmationCode, MergeConfirmationRequest,
    MergeConfirmationResponse, MfaChallengeResponse, MfaCompleteRequest, MfaEmailStartRequest,
    MfaEmailStartResponse, OAuthCallbackResponse, OAuthLinkResponse, OAuthLoginResponse,
    OAuthStartResponse, OnboardMemberRequest, OnboardMemberResponse, OwnNameStartRequest,
    OwnNameStartResponse, PasskeyAuthFinishRequest, PasskeyAuthStartRequest,
    PasskeyAuthStartResponse, PasskeyRegisterFinishRequest, PasskeyRegisterFinishResponse,
    PasskeyRegisterStartRequest, PasskeyRegisterStartResponse, PersonalDataExportResponse,
    PersonalEffectDto, PhoneCodeStartRequest, PhoneCodeStartResponse, PhoneCodeVerifyRequest,
    PhoneCodeVerifyResponse, PhoneCodeVerifySuccess, PlanMergeRequest, RecoverMemberContactRequest,
    RecoverMemberContactResponse, RecoveryPasswordRequest, SaveRegistrationRequest,
    ServiceTokenResponse, SetPersonalPermissionRequest, SetScreenPinRequest,
    TrustedComputerIssuedResponse, UnlockRequest, UnlockScreenRequest,
};
use oxi_auth_core::external::LinkedExternalAccount;
use oxi_auth_core::factors::{EmailOtpPurpose, PasskeyRecord};
use oxi_auth_core::import::{
    ImportBatchReport, ImportReportCounts, RollbackReport, RollbackSkipReason, SkippedActivePerson,
};
use oxi_auth_core::invitation::{
    CheckedInvitation, CounterDraft, NewInvitation, RegistrationDraft,
};
use oxi_auth_core::mail::MailPlace;
use oxi_auth_core::merge::Fingerprint;
use oxi_auth_core::oauth::{
    OAuthProviderKind, SuggestedName, TelegramUserId, VerifiedExternalIdentity,
    VerifiedTelegramUser,
};
use oxi_auth_core::older_session::OlderSession;
use oxi_auth_core::one_time::{CodeChannel, CodePurpose, OneTimeCode, OneTimeValue};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::phone::{PhoneMessage, PhoneRecipient};
use oxi_auth_core::ports::{
    ChallengeAction, ChallengeContext, CounterOnboarding, InvitationRenewal, NewPersonal, TypedName,
};
use oxi_auth_core::recovery::RecentAddition;
use oxi_auth_core::rights::{MembershipStatus, PersonStatus, PersonalEffect};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::totp::MfaChallengeRecord;
use uuid::Uuid;

const SECRET: &str = "aigerim-2025550100";

fn hides(name: &str, value: &impl Debug) {
    let printed = format!("{value:?}");
    assert!(printed.starts_with(name), "{printed}");
    for part in ["aigerim", "2025550100"] {
        assert!(!printed.contains(part), "{printed}");
    }
}

#[test]
fn records_of_people_and_secrets_print_neither() {
    let (id, now) = (Uuid::now_v7(), Utc::now());
    let secret = || SECRET.to_owned();
    let external = VerifiedExternalIdentity {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: secret(),
        email: Some(secret()),
        email_verified: true,
        oidc_id_token_verified: true,
    };
    hides("VerifiedExternalIdentity", &external);
    let telegram = VerifiedTelegramUser {
        user_id: TelegramUserId::new(7_012_345_678).unwrap(),
        first_name: Some(secret()),
        last_name: Some(secret()),
        username: Some(secret()),
        auth_date: 1,
        assertion_digest: secret(),
        replay_window_secs: 1,
    };
    hides("VerifiedTelegramUser", &telegram);
    let start = PasskeyAuthStartRequest {
        tenant_id: id,
        identifier: secret(),
        client: ClientKind::App,
    };
    hides("PasskeyAuthStartRequest", &start);
    let value = OneTimeValue {
        kind: "mfa_challenge",
        id_hash: secret(),
        tenant_id: id,
        person_id: Some(id),
        payload: serde_json::json!({ "email": SECRET }),
        expires_at: now,
    };
    hides("OneTimeValue", &value);
    let code = OneTimeCode {
        id_hash: secret(),
        tenant_id: id,
        person_id: Some(id),
        channel: CodeChannel::Email,
        purpose: CodePurpose::SignIn,
        claim: None,
        target_hash: secret(),
        code_hash: secret(),
        attempts_left: 3,
        expires_at: now,
    };
    hides("OneTimeCode", &code);
    let linked = LinkedExternalAccount {
        id,
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: secret(),
        used_for: EntranceUse::SignIn,
        linked_at: now,
        leaves_at: None,
    };
    hides("LinkedExternalAccount", &linked);
    let invitation = NewInvitation {
        id,
        tenant_id: id,
        place_id: id,
        email: Email::parse(&format!("{SECRET}@example.org")).unwrap(),
        locale: None,
        role_id: id,
        requires_second_factor: false,
        token_hash: secret(),
        invited_by: id,
        expires_at: now,
    };
    hides("NewInvitation", &invitation);
    let challenge = MfaChallengeRecord {
        challenge_id: secret(),
        tenant_id: id,
        person_id: id,
        client_id: "web".to_owned(),
        client: ClientKind::App,
        issue_id_token: false,
        nonce: Some(secret()),
        person_epoch: Some(1),
        membership_epoch: Some(1),
        sender_binding_hash: Some(secret()),
        methods: vec!["totp".to_owned()],
        primary_amr: vec!["pwd".to_owned()],
        expires_at: now,
    };
    hides("MfaChallengeRecord", &challenge);
    let passkey = PasskeyRecord {
        id,
        person_id: id,
        rp_id: "example.org".to_owned(),
        credential_id: secret(),
        credential_json: serde_json::json!({ "key": SECRET }),
        sign_count: 1,
        backup_eligible: true,
        backup_state: true,
        label: secret(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
    };
    hides("PasskeyRecord", &passkey);
    hides(
        "OAuthStartResponse",
        &OAuthStartResponse {
            authorization_url: format!("https://idp.example/auth?state={SECRET}"),
            state: secret(),
        },
    );
    hides(
        "OAuthLinkResponse",
        &OAuthLinkResponse {
            linked: true,
            issuer: "https://accounts.google.com".to_owned(),
            subject: secret(),
            person_id: id,
        },
    );
    hides(
        "PasskeyRegisterStartRequest",
        &PasskeyRegisterStartRequest {
            username: Some(secret()),
            display_name: Some(secret()),
        },
    );
    hides(
        "PasskeyRegisterStartResponse",
        &PasskeyRegisterStartResponse {
            challenge_id: secret(),
            options: serde_json::json!({ "challenge": SECRET }),
        },
    );
    hides(
        "PasskeyRegisterFinishRequest",
        &PasskeyRegisterFinishRequest {
            challenge_id: secret(),
            label: secret(),
            credential: serde_json::json!({ "rawId": SECRET }),
        },
    );
    hides(
        "PasskeyRegisterFinishResponse",
        &PasskeyRegisterFinishResponse {
            registered: true,
            credential_id: secret(),
            label: secret(),
            backup_eligible: true,
            backup_state: true,
            created_at: now,
            session: None,
        },
    );
    hides(
        "PasskeyAuthStartResponse",
        &PasskeyAuthStartResponse {
            challenge_id: secret(),
            options: serde_json::json!({ "challenge": SECRET }),
        },
    );
    hides(
        "PasskeyAuthFinishRequest",
        &PasskeyAuthFinishRequest {
            challenge_id: secret(),
            credential: serde_json::json!({ "signature": SECRET }),
        },
    );
    hides(
        "EmailOtpVerifyRequest",
        &EmailOtpVerifyRequest {
            challenge_id: secret(),
            purpose: EmailOtpPurpose::AddressValidation,
            code: secret(),
        },
    );
    hides(
        "MfaCompleteRequest",
        &MfaCompleteRequest {
            mfa_challenge_id: secret(),
            code: Some(secret()),
            recovery_code: Some(secret()),
            password: Some(secret()),
            email_challenge_id: Some(secret()),
            email_code: Some(secret()),
        },
    );
    hides(
        "MfaChallengeResponse",
        &MfaChallengeResponse {
            mfa_required: true,
            mfa_challenge_id: secret(),
            methods: vec!["totp".to_owned()],
            expires_in_secs: 300,
            tenant_id: id,
            person_id: id,
            password_change_advised: false,
        },
    );
    hides(
        "MePerson",
        &MePerson {
            person_id: id,
            membership_id: id,
            place_id: id,
            display_name: Some(secret()),
            locale: Some("kk".to_owned()),
            screen_locked: false,
        },
    );
    hides(
        "RecoveryPasswordRequest",
        &RecoveryPasswordRequest {
            recovery_token: secret(),
            new_password: secret(),
            remove_recent: false,
        },
    );
    hides("AddContactRequest", &AddContactRequest { email: secret() });
    hides(
        "ContactResponse",
        &ContactResponse {
            id,
            kind: ContactKind::Email,
            value: secret(),
            in_full: true,
            proved: true,
            primary: true,
            leaves_at: None,
        },
    );
    hides(
        "EmailOtpStartRequest",
        &EmailOtpStartRequest {
            tenant_id: id,
            email: Some(secret()),
            contact_id: Some(id),
            purpose: EmailOtpPurpose::AddressValidation,
            language: None,
        },
    );
    hides(
        "OwnNameStartRequest",
        &OwnNameStartRequest {
            tenant_id: id,
            name: secret(),
            language: None,
        },
    );
    hides(
        "OwnNameStartResponse",
        &OwnNameStartResponse {
            challenge_id: secret(),
            expires_in_secs: 600,
            masked_email: Some(secret()),
        },
    );
    hides("TypedName", &TypedName::parse(SECRET).unwrap());
    let otp_start_resp = EmailOtpStartResponse {
        challenge_id: secret(),
        mfa_credit: false,
        expires_in_secs: 600,
    };
    hides("EmailOtpStartResponse", &otp_start_resp);
    let round_trip: EmailOtpStartResponse =
        serde_json::from_value(serde_json::to_value(&otp_start_resp).unwrap()).unwrap();
    assert_eq!(round_trip, otp_start_resp);
    hides(
        "EmailOtpVerifyResponse",
        &EmailOtpVerifyResponse {
            verified: true,
            purpose: EmailOtpPurpose::AccountRecovery,
            satisfies_mfa: false,
            contact_id: Some(id),
            address_proof: Some(secret()),
            existing_account: Some(false),
            recovery_token: Some(secret()),
            recent_additions: Vec::new(),
            older_account: false,
        },
    );
    let can = CanRequest {
        subject_token: Some(secret()),
        questions: vec![CanQuestion {
            permission: "resources:read".to_owned(),
            place_id: id,
        }],
    };
    hides("CanRequest", &can);
    let set_personal = SetPersonalPermissionRequest {
        membership_id: id,
        permission: "resources:write".to_owned(),
        effect: PersonalEffectDto::Deny,
        place_id: id,
        expires_at: None,
        reason: Some(secret()),
    };
    hides("SetPersonalPermissionRequest", &set_personal);
    let new_personal = NewPersonal {
        membership_id: id,
        permission: "resources:write".to_owned(),
        effect: PersonalEffect::Deny,
        place_id: id,
        expires_at: None,
        reason: Some(secret()),
    };
    hides("NewPersonal", &new_personal);
    hides(
        "OAuthLoginResponse",
        &OAuthLoginResponse {
            session: LoginResponse {
                access_token: secret(),
                token_type: "Bearer".to_owned(),
                expires_in_secs: 900,
                id_token_jwt: Some(secret()),
                refresh_token: Some(secret()),
                session_id: id,
                tenant_id: id,
                place_id: id,
                membership_id: id,
                person_id: id,
                password_change_advised: false,
            },
            suggested_name: Some(SuggestedName {
                given_name: Some(secret()),
                family_name: Some(secret()),
            }),
        },
    );
    hides(
        "EarlyConsentRequest",
        &EarlyConsentRequest {
            tenant_id: id,
            secret: Some(secret()),
            request: id,
            code: "privacy_policy".to_owned(),
            of_organization: false,
            version: 1,
            language: "kk".to_owned(),
            method: "checkbox_web".to_owned(),
        },
    );
    hides(
        "EarlyConsentResponse",
        &EarlyConsentResponse { secret: secret() },
    );
    hides(
        "ClaimConsentsRequest",
        &ClaimConsentsRequest { secret: secret() },
    );
    hides(
        "LoginCodeRequest",
        &LoginCodeRequest {
            challenge_id: secret(),
            code: secret(),
            client: ClientKind::App,
            client_id: Some("oxi-web".to_owned()),
        },
    );
    hides(
        "MfaEmailStartRequest",
        &MfaEmailStartRequest {
            mfa_challenge_id: secret(),
            language: None,
        },
    );
    hides(
        "MfaEmailStartResponse",
        &MfaEmailStartResponse {
            email_challenge_id: secret(),
            expires_in_secs: 600,
        },
    );
    hides(
        "SetScreenPinRequest",
        &SetScreenPinRequest { pin: secret() },
    );
    hides(
        "UnlockScreenRequest",
        &UnlockScreenRequest { pin: secret() },
    );
    hides(
        "ServiceTokenResponse",
        &ServiceTokenResponse {
            access_token: secret(),
            token_type: "Bearer".to_owned(),
            expires_in_secs: 300,
        },
    );
    hides(
        "IssuedKeyResponse",
        &IssuedKeyResponse {
            key: secret(),
            view: KeyView {
                id,
                begins_with: "oxi_s_abcd".to_owned(),
                state: "live".to_owned(),
                created_at: now,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
            },
        },
    );
    hides(
        "TrustedComputerIssuedResponse",
        &TrustedComputerIssuedResponse {
            id,
            label: "front-desk".to_owned(),
            created_at: now,
            token: secret(),
        },
    );
    let fingerprint: Fingerprint =
        serde_json::from_str(&format!("\"{}\"", "a".repeat(64))).unwrap();
    hides(
        "PlanMergeRequest",
        &PlanMergeRequest {
            kept: id,
            gone: id,
            second_access_token: Some(SecretString::new(secret())),
        },
    );
    hides(
        "MergeConfirmationRequest",
        &MergeConfirmationRequest {
            kept: id,
            gone: id,
            record: id,
            fingerprint: fingerprint.clone(),
            second_access_token: Some(SecretString::new(secret())),
            language: None,
        },
    );
    hides(
        "MergeConfirmationResponse",
        &MergeConfirmationResponse {
            challenge_id: secret(),
            expires_in_secs: 600,
        },
    );
    hides(
        "MergeConfirmationCode",
        &MergeConfirmationCode {
            challenge_id: secret(),
            code: secret(),
        },
    );
    hides(
        "ExecuteMergeRequest",
        &ExecuteMergeRequest {
            kept: id,
            gone: id,
            fingerprint,
            second_access_token: Some(SecretString::new(secret())),
            confirmations: vec![MergeConfirmationCode {
                challenge_id: secret(),
                code: secret(),
            }],
        },
    );
    hides(
        "Link",
        &OAuthCallbackResponse::Link(OAuthLinkResponse {
            linked: true,
            issuer: "https://accounts.google.com".to_owned(),
            subject: secret(),
            person_id: id,
        }),
    );
    hides(
        "RecentAddition::Contact",
        &RecentAddition::Contact {
            contact_kind: ContactKind::Email,
            masked: secret(),
            added_at: now,
        },
    );
    let older_session = OlderSession {
        person_id: id,
        fingerprint: secret(),
        authenticated_at: now,
        expires_at: now,
    };
    hides("OlderSession", &older_session);
    let exchange_req = ExchangeSessionRequest {
        tenant_id: id,
        older_token: secret(),
        client_id: Some("mobile".to_owned()),
        client: ClientKind::App,
        issue_id_token: false,
        nonce: None,
    };
    hides("ExchangeSessionRequest", &exchange_req);
    hides(
        "AddressProofRequiredResponse",
        &AddressProofRequiredResponse {
            error: "address_proof_required".to_owned(),
            message: "confirm address".to_owned(),
            challenge_id: secret(),
            expires_in_secs: 600,
        },
    );
    hides(
        "ImportBatchReport",
        &ImportBatchReport::new(Some(id), false, 1, ImportReportCounts::default()),
    );
    hides(
        "RollbackReport",
        &RollbackReport {
            batch_id: id,
            dry_run: true,
            found: 1,
            eligible: 0,
            rolled_back: 0,
            aborted: true,
            skipped_active: vec![SkippedActivePerson {
                person_id: id,
                reasons: [RollbackSkipReason::SignedIn].into_iter().collect(),
            }],
        },
    );
    hides(
        "UnlockRequest",
        &UnlockRequest {
            pin: secret(),
            refresh_token: Some(secret()),
            issue_id_token: true,
        },
    );
    let parsed_email = Email::parse(&format!("{SECRET}@example.org")).unwrap();
    hides(
        "CheckedInvitation",
        &CheckedInvitation {
            id,
            place_id: id,
            role_id: id,
            requires_second_factor: false,
            email: parsed_email.clone(),
            locale: Some(secret()),
            invited_by: id,
            expires_at: now,
        },
    );
    hides(
        "RegistrationDraft",
        &RegistrationDraft {
            invitation_id: secret(),
            tenant_id: id,
            display_name: Some(secret()),
            locale: Some(secret()),
            requires_second_factor: false,
            created_at_counter: false,
            updated_at: now,
            expires_at: now,
        },
    );
    hides(
        "CounterDraft",
        &CounterDraft {
            token_hash: secret(),
            id,
            tenant_id: id,
            place_id: id,
            email: format!("{SECRET}@example.org"),
            display_name: Some(secret()),
            locale: Some(secret()),
            requires_second_factor: false,
            invited_by: id,
            created_at: now,
            updated_at: now,
            expires_at: now,
        },
    );
    hides(
        "InvitationRenewal",
        &InvitationRenewal {
            invitation_id: id,
            token_hash: secret(),
            expires_at: now,
        },
    );
    hides(
        "CounterOnboarding",
        &CounterOnboarding {
            invitation_id: id,
            tenant_id: id,
            place_id: id,
            email: parsed_email,
            display_name: Some(secret()),
            locale: Some(secret()),
            role_id: Some(id),
            requires_second_factor: false,
            token_hash: secret(),
            expires_at: now,
        },
    );
    hides(
        "CreateInvitationRequest",
        &CreateInvitationRequest {
            place_id: id,
            email: format!("{SECRET}@example.org"),
            role_id: id,
            locale: None,
            display_name: Some(secret()),
            requires_second_factor: false,
            expires_in_secs: Some(3600),
            expires_at: None,
        },
    );
    hides(
        "InvitationResponse",
        &InvitationResponse {
            id,
            place_id: id,
            email: format!("{SECRET}@example.org"),
            locale: Some(secret()),
            role_id: Some(id),
            invited_by: id,
            created_at: now,
            expires_at: now,
        },
    );
    hides(
        "InspectInvitationRequest",
        &InspectInvitationRequest {
            tenant_id: id,
            token: secret(),
        },
    );
    hides(
        "SaveRegistrationRequest",
        &SaveRegistrationRequest {
            tenant_id: id,
            token: secret(),
            display_name: Some(secret()),
            locale: None,
        },
    );
    hides(
        "InvitationInspectResponse",
        &InvitationInspectResponse {
            place_id: id,
            role_id: Some(id),
            email: format!("{SECRET}@example.org"),
            locale: Some(secret()),
            display_name: Some(secret()),
            requires_second_factor: false,
            expires_at: now,
            existing_account: false,
        },
    );
    hides(
        "AcceptInvitationRequest",
        &AcceptInvitationRequest {
            tenant_id: id,
            token: secret(),
            password: Some(secret()),
            display_name: Some(secret()),
            locale: None,
            client: ClientKind::Browser,
            client_id: Some("web".to_owned()),
            issue_id_token: false,
            nonce: Some(secret()),
        },
    );
    hides(
        "AcceptInvitationResponse",
        &AcceptInvitationResponse {
            session: LoginResponse {
                access_token: secret(),
                token_type: "Bearer".to_owned(),
                expires_in_secs: 900,
                id_token_jwt: Some(secret()),
                refresh_token: Some(secret()),
                session_id: id,
                tenant_id: id,
                place_id: id,
                membership_id: id,
                person_id: id,
                password_change_advised: false,
            },
            role_granted: true,
        },
    );
    hides(
        "MemberCardResponse",
        &MemberCardResponse {
            membership_id: id,
            person_id: id,
            tenant_id: id,
            status: MembershipStatus::Active,
            person_status: PersonStatus::Active,
            display_name: Some(secret()),
            locale: Some(secret()),
            requires_second_factor: false,
            recovery_pending_since: None,
            assignments: Vec::new(),
            contacts: Some(vec![ContactResponse {
                id,
                kind: ContactKind::Email,
                value: format!("{SECRET}@example.org"),
                in_full: true,
                proved: true,
                primary: true,
                leaves_at: None,
            }]),
        },
    );
    hides(
        "OnboardMemberRequest",
        &OnboardMemberRequest {
            place_id: id,
            email: format!("{SECRET}@example.org"),
            display_name: Some(secret()),
            locale: None,
            role_id: Some(id),
            requires_second_factor: false,
            expires_in_secs: Some(3600),
            expires_at: None,
        },
    );
    hides(
        "OnboardMemberResponse",
        &OnboardMemberResponse {
            invitation_id: id,
            place_id: id,
            role_id: Some(id),
            email: format!("{SECRET}@example.org"),
            display_name: Some(secret()),
            locale: Some(secret()),
            requires_second_factor: false,
            expires_at: now,
        },
    );
    hides(
        "RecoverMemberContactRequest",
        &RecoverMemberContactRequest {
            lost_contact_id: id,
            new_email: format!("{SECRET}@example.org"),
        },
    );
    hides(
        "RecoverMemberContactResponse",
        &RecoverMemberContactResponse {
            challenge_id: secret(),
            expires_in_secs: 600,
        },
    );

    let cancel = CancelErasureRequest {
        tenant_id: Some(id),
        identifier: Some(secret()),
        password: Some(secret()),
        totp_code: Some(secret()),
        recovery_code: Some(secret()),
    };
    hides("CancelErasureRequest", &cancel);

    let profile = ExportedProfile {
        person_id: id,
        status: "active".to_owned(),
        display_name: Some(secret()),
        name_confirmed_at: Some(now),
        locale: Some("kk".to_owned()),
        created_at: now,
    };
    hides("ExportedProfile", &profile);

    let exported_contact = ExportedContact {
        id,
        kind: ContactKind::Email,
        value: format!("{SECRET}@example.org"),
        verified_at: Some(now),
        is_primary: true,
        used_for: "sign_in".to_owned(),
    };
    hides("ExportedContact", &exported_contact);

    let exported_ext = ExportedExternalIdentity {
        id,
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: secret(),
        used_for: "sign_in".to_owned(),
        linked_at: now,
    };
    hides("ExportedExternalIdentity", &exported_ext);

    let exported_passkey = ExportedPasskey {
        id,
        rp_id: "example.org".to_owned(),
        label: secret(),
        backup_eligible: true,
        backup_state: false,
        created_at: now,
        last_used_at: None,
    };
    hides("ExportedPasskey", &exported_passkey);

    let export = PersonalDataExportResponse {
        exported_at: now,
        profile,
        contacts: vec![exported_contact],
        memberships: Vec::new(),
        consents: Vec::new(),
        sessions: Vec::new(),
        external_identities: vec![exported_ext],
        passkeys: vec![exported_passkey],
        open_erasure: None,
    };
    hides("PersonalDataExportResponse", &export);
    let email = Email::parse(&format!("{SECRET}@example.org")).unwrap();
    hides(
        "AddressCodePolicy",
        &AddressCodePolicy::new(SecretString::new(secret())),
    );
    hides(
        "StartAddressCodeRequest",
        &StartAddressCodeRequest {
            tenant_id: id,
            place_id: None,
            email: &email,
            language: None,
            client_ip: SECRET,
            idempotency_key: Some(SECRET),
            now,
        },
    );
    let pending_mail = PendingAddressCodeMail::from_parts(
        MailPlace::root(id),
        None,
        &email,
        SecretString::new(secret()),
        SECRET,
    )
    .with_idempotency_delivery(id, secret(), secret(), now, now);
    hides("PendingAddressCodeMail", &pending_mail);
    hides(
        "AddressCodeStartRecord",
        &AddressCodeStartRecord {
            challenge_id: secret(),
            target_hash: secret(),
            expires_at: now,
            delivered: false,
        },
    );
    hides(
        "StartedAddressCode",
        &StartedAddressCode {
            challenge_id: secret(),
            expires_at: now,
            expires_in_secs: 600,
            mail: Some(pending_mail),
        },
    );
    hides(
        "VerifyAddressCodeRequest",
        &VerifyAddressCodeRequest {
            tenant_id: id,
            challenge_id: SECRET,
            code: SECRET,
            email: &email,
            client_ip: SECRET,
            now,
        },
    );
    hides(
        "ChallengeContext",
        &ChallengeContext {
            action: ChallengeAction::Login,
            client_ip: SECRET,
            host: "auth.example.test",
            token: Some(SECRET),
        },
    );
    hides(
        "DpopCheck",
        &DpopCheck {
            proof: SECRET,
            expected_method: "GET",
            expected_htu: "https://auth.example.test/v1/auth/me",
            expected_access_token: Some(SECRET),
            expected_jkt: None,
            now,
        },
    );
    hides(
        "VerifiedAddressCode::NewAddress",
        &VerifiedAddressCode::NewAddress {
            address_proof: secret(),
            proof_expires_at: now,
        },
    );
    hides(
        "VerifiedDpopProof",
        &VerifiedDpopProof {
            jkt: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".to_owned(),
            jti: secret(),
            iat: 1_800_000_000,
            alg: "EdDSA",
        },
    );
    let phone_msg = PhoneMessage {
        id,
        place: MailPlace::root(id),
        language: None,
        purpose: CodePurpose::SignIn,
        recipient: PhoneRecipient::from_e164("+12025550100").unwrap(),
        code: SecretString::new(secret()),
        expires_in_minutes: 10,
    };
    hides("PhoneMessage", &phone_msg);
    let phone_start = PhoneCodeStartRequest {
        tenant_id: id,
        phone: Some(secret()),
        contact_id: None,
        purpose: EmailOtpPurpose::SignIn,
        language: None,
    };
    hides("PhoneCodeStartRequest", &phone_start);
    let phone_start_resp = PhoneCodeStartResponse {
        challenge_id: secret(),
        mfa_credit: false,
        expires_in_secs: 600,
    };
    hides("PhoneCodeStartResponse", &phone_start_resp);
    let phone_verify = PhoneCodeVerifyRequest {
        challenge_id: secret(),
        purpose: EmailOtpPurpose::SignIn,
        code: secret(),
        client_id: Some(secret()),
        client: ClientKind::Browser,
        issue_id_token: false,
        nonce: Some(secret()),
    };
    hides("PhoneCodeVerifyRequest", &phone_verify);
    let phone_verify_resp = PhoneCodeVerifyResponse {
        verified: true,
        purpose: EmailOtpPurpose::AddressValidation,
        satisfies_mfa: false,
        contact_id: None,
        address_proof: Some(secret()),
        existing_account: Some(false),
        recovery_token: Some(secret()),
        recent_additions: vec![RecentAddition::Contact {
            contact_kind: ContactKind::Phone,
            masked: secret(),
            added_at: now,
        }],
    };
    hides("PhoneCodeVerifyResponse", &phone_verify_resp);
    hides(
        "Login",
        &PhoneCodeVerifySuccess::Login(LoginResponse {
            access_token: secret(),
            token_type: "Bearer".to_owned(),
            expires_in_secs: 900,
            id_token_jwt: Some(secret()),
            refresh_token: Some(secret()),
            session_id: id,
            tenant_id: id,
            place_id: id,
            membership_id: id,
            person_id: id,
            password_change_advised: false,
        }),
    );
    hides(
        "Verified",
        &PhoneCodeVerifySuccess::Verified(phone_verify_resp),
    );
}
