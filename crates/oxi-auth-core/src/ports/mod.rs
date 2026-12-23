//! Typed hexagonal ports, one file per room.

use std::collections::BTreeSet;

mod access_keys;
mod agents;
mod attempts;
mod audit;
mod challenge;
mod consents;
mod contacts;
mod credentials;
mod delegations;
mod erasure;
mod factors;
mod import;
mod invitations;
mod keys;
mod letters;
mod management;
mod memberships;
mod merges;
mod names;
mod older_sessions;
mod one_time;
mod outbox;
mod people;
mod phone;
mod places;
mod providers;
mod recovery;
mod roles;
mod screen_pins;
mod services;
mod sessions;
mod trusted_places;

pub use crate::mail::{DynMailSender, MailSender};
pub use access_keys::{AccessKeyStore, DynAccessKeyStore, KeyActor, NewKeyRequest};
pub use agents::{AgentStore, DynAgentStore, NewAgent, StoredAgent};
pub use attempts::{AttemptStore, DynAttemptStore};
pub use audit::{AuditStore, DynAuditStore};
pub use challenge::{
    ChallengeAction, ChallengeContext, ChallengeGate, DynChallengeGate, NoopChallengeGate,
};
pub use consents::{
    AcceptanceSpec, ConsentPolicy, ConsentStore, DynConsentPolicy, DynConsentStore, NoDocuments,
    Representation, SpokenBy, WithdrawalSpec,
};
pub use contacts::{ContactStore, DynContactStore};
pub use credentials::{CredentialStore, DynCredentialStore};
pub use delegations::{DelegationStore, DynDelegationStore};
pub use erasure::{
    DynErasureStore, ErasureAsk, ErasureReadinessState, ErasureSnapshot, ErasureStore,
    ImportWaitingErasure, MAX_WAITING_IMPORT_BATCH,
};
pub use factors::{
    DynFactorStore, FactorStore, SealedSecretCounts, SealedSecretKind, SealedSecretSample,
    UpdatePasskeyAuthSpec, format_unreadable_sealing_keys, verify_sealed_totp_samples,
};
pub use import::{DynImportStore, FinishedImport, ImportStore};
pub use invitations::{
    CounterOnboarding, DynInvitationStore, InvitationRenewal, InvitationStore, SavedRegistration,
};
pub use keys::{
    DynKeyMetadataStore, KeyMetadataStore, KeyPromotion, KeyRevocation, SigningKeyMetadata,
};
pub use letters::{DynLetterStore, LetterDelivery, LetterStore};
pub use management::{ByServer, DynManagementStore, ManagementStore};
pub use memberships::{
    DynMembershipStore, MemberFilter, MemberRoleInfo, MemberSummary, MembershipStore,
};
pub use merges::{DynMergeStore, MergeAgreement, MergeAsker, MergeOrder, MergeStore, StoredMerge};
pub use names::{DynPersonFinder, MAX_NAME_CHARS, MAX_RAW_NAME_BYTES, PersonFinder, TypedName};
pub use older_sessions::{
    DynOlderSessionStore, DynOlderSessionVerifier, OlderSessionStore, OlderSessionVerifier,
};
pub use one_time::{DynOneTimeStore, OneTimeStore};
pub use outbox::{
    Backlog, DynEventSink, DynOutboxStore, EventSink, EventsNotNeeded, NotTaken, OutboxStore,
    OutgoingEvent,
};
pub use people::{DynPeopleStore, PeopleStore};
pub use phone::{DynPhoneSender, PhoneChannelSender, PhoneSender};
pub use places::{
    DynPlaceStore, NewOrganization, PlaceSpec, PlaceStore, StoredPlace, TenantPolicy,
};
pub use providers::{
    AsyncPasswordHasher, BreachChecker, BreachListKind, BreachLookup,
    CompletedPasskeyAuthentication, CompletedPasskeyRegistration, DynAsyncPasswordHasher,
    DynBreachChecker, DynOAuthIdpClient, DynPasskeyCeremonyProvider, OAuthIdpClient,
    PasskeyCeremonyProvider,
};
pub use recovery::{DynRecoveryStore, RecoveryStore};
pub use roles::{
    Actor, DynRoleStore, NewAssignment, NewPersonal, RoleActor, RoleChange, RoleHolder, RoleStore,
    StoredRole, validate_personal_reason, validate_role_name,
};
pub use screen_pins::{DynScreenPinStore, ScreenPinStore};
pub use services::{DynServiceStore, NewService, ServiceStore, StoredService};
pub use sessions::{DynSessionStore, SessionStore};
pub use trusted_places::{DynTrustedPlaceStore, TrustedPlaceStore};

/// Helper to build a default allowed-scopes set from a slice.
pub fn scope_set<I, S>(items: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    items.into_iter().map(Into::into).collect()
}
