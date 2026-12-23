//! The service that talks to the journal and to the steps. The storage stays with the caller.

use std::collections::BTreeSet;
use std::sync::Arc;

use thiserror::Error;

use super::journal::{
    Acknowledged, ErasureJournal, JournalError, JournalLine, JournalPage, ReceiptError,
};
use super::steps::{
    DynErasureStep, ErasureStep, KnownStep, StepAnswer, StepFailure, StepOrder, StepOwner,
};
use crate::code::Code;

/// Cannot be made without a journal:
///
/// ```compile_fail,E0061
/// use oxi_auth_core::erasure::Eraser;
/// let eraser = Eraser::new(vec![]);
/// ```
pub struct Eraser<J> {
    journal: J,
    steps: Vec<Arc<DynErasureStep<'static>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EraserError {
    #[error("two steps are called {0}")]
    SameName(Code),
    #[error("the module has no step of its own")]
    NoModuleStep,
}

/// The line has to be sent again. Nothing may be erased meanwhile.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SendError {
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
}

impl<J: ErasureJournal> Eraser<J> {
    pub fn new(journal: J, steps: Vec<Arc<DynErasureStep<'static>>>) -> Result<Self, EraserError> {
        let mut names = BTreeSet::new();
        for step in &steps {
            if !names.insert(step.name()) {
                return Err(EraserError::SameName(step.name()));
            }
        }
        if steps.iter().all(|step| step.owner() != StepOwner::Module) {
            return Err(EraserError::NoModuleStep);
        }
        Ok(Self { journal, steps })
    }

    /// The external journal backing this eraser.
    pub fn journal(&self) -> &J {
        &self.journal
    }

    /// Steps this version has code for. They are written to the database before it serves.
    pub fn steps(&self) -> Vec<KnownStep> {
        self.steps
            .iter()
            .map(|step| KnownStep {
                name: step.name(),
                owner: step.owner(),
                retired: false,
            })
            .collect()
    }

    /// Send the line. An error says nothing about whether the journal has it: send it again.
    pub async fn send(&self, line: &JournalLine) -> Result<Acknowledged, SendError> {
        let receipt = self.journal.append(line).await?;
        Ok(Acknowledged::new(line.clone(), receipt)?)
    }

    pub async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        self.journal.read(cursor).await
    }

    /// Run a step. A step this version has no code for is a failure, never `Done`.
    pub async fn run(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        let step = self.steps.iter().find(|step| step.name() == *order.step());
        match step {
            Some(step) => step.erase(order).await,
            None => Err(StepFailure {
                reason: const { Code::fixed(UNKNOWN_STEP) },
            }),
        }
    }
}

/// Reason of a step that this version has no code for.
pub const UNKNOWN_STEP: &str = "unknown_step";
