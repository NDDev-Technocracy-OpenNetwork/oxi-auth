//! Ports of consents: the storage, and what only the project can say.

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::clock::Clock;
use crate::consent::{
    Code, Consents, Demand, Document, DocumentKey, Language, NewVersion, PendingSecret, Published,
    Rows, Text, Version, VersionLabel, Withdrawal, WithdrawalRule,
};
use crate::error::AuthResult;

/// Who speaks, by the number of the person. The storage turns it into a dossier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpokenBy {
    Person,
    Representative {
        person: Uuid,
        representation: Representation,
    },
}

/// On what basis somebody decides for a person, and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Representation {
    pub basis: Code,
    pub until: DateTime<Utc>,
}

/// A person accepts one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceSpec {
    pub document: DocumentKey,
    /// Made when the screen is shown, so that a retry carries the same one.
    pub request: Uuid,
    pub version: i64,
    pub language: Language,
    pub method: Code,
}

/// A person takes a consent back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalSpec {
    pub document: DocumentKey,
    pub request: Uuid,
    pub method: Code,
}

/// Storage of documents and consents. Every call reads the clock after it has the lock.
#[dynosaur::dynosaur(pub DynConsentStore = dyn(box) ConsentStore)]
pub trait ConsentStore: Send + Sync {
    /// Publish a version. The same version again changes nothing.
    fn publish_document(
        &self,
        document: DocumentKey,
        version: NewVersion,
    ) -> impl Future<Output = AuthResult<Published<Version>>> + Send;

    /// Add a translation to a published version.
    fn add_document_text(
        &self,
        document: DocumentKey,
        version: VersionLabel,
        text: Text,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Documents with all their versions. One that was never published is not in the answer.
    fn documents(
        &self,
        documents: Vec<DocumentKey>,
    ) -> impl Future<Output = AuthResult<Vec<Document>>> + Send;

    /// What this person has said, for reading.
    fn consents_of(&self, person: Uuid) -> impl Future<Output = AuthResult<Consents>> + Send;

    fn accept(
        &self,
        person: Uuid,
        spec: AcceptanceSpec,
        by: SpokenBy,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<Rows>> + Send;

    fn withdraw(
        &self,
        person: Uuid,
        spec: WithdrawalSpec,
        by: SpokenBy,
        rule: WithdrawalRule,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<Withdrawal>> + Send;

    /// Accept before there is an account. The first acceptance of a registration starts its term.
    fn accept_early(
        &self,
        secret: &PendingSecret,
        spec: AcceptanceSpec,
        waits: Duration,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Give the person what was accepted under this secret for `tenant_id` (and project-wide
    /// documents). Returns how many consents they got.
    fn claim_early(
        &self,
        person: Uuid,
        tenant_id: Uuid,
        secret: &PendingSecret,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<usize>> + Send;

    /// Part of an erasure: cut the consents off from these people. Consents stay.
    fn unlink_consents(&self, people: Vec<Uuid>) -> impl Future<Output = AuthResult<u64>> + Send;
}

/// What the module does not know: the documents a person needs, and who decides for whom.
#[dynosaur::dynosaur(pub DynConsentPolicy = dyn(box) ConsentPolicy)]
pub trait ConsentPolicy: Send + Sync {
    /// Documents to accept in this organization. `None` is somebody who has no account yet. Their
    /// age and other circumstances are known to the project.
    fn demands(
        &self,
        person: Option<Uuid>,
        organization: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<Demand>>> + Send;

    /// What it means when this person takes the consent back.
    fn withdrawal_rule(
        &self,
        person: Uuid,
        document: &DocumentKey,
    ) -> impl Future<Output = AuthResult<WithdrawalRule>> + Send;

    /// Whether `representative` decides for `person`. The project has checked it.
    fn representation(
        &self,
        representative: Uuid,
        person: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Representation>>> + Send;

    /// How long consents of an unfinished registration wait.
    fn early_consents_wait(&self) -> Duration;
}

/// A project without documents.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDocuments;

impl ConsentPolicy for NoDocuments {
    async fn demands(&self, _: Option<Uuid>, _: Uuid) -> AuthResult<Vec<Demand>> {
        Ok(Vec::new())
    }

    async fn withdrawal_rule(&self, _: Uuid, _: &DocumentKey) -> AuthResult<WithdrawalRule> {
        Ok(WithdrawalRule::Optional)
    }

    async fn representation(&self, _: Uuid, _: Uuid) -> AuthResult<Option<Representation>> {
        Ok(None)
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::hours(24)
    }
}
