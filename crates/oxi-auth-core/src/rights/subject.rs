//! The port for a special rule of a project about one subject, such as a closed case.

use std::future::Future;

use thiserror::Error;
use uuid::Uuid;

use super::access::{Access, Denial, DenialCause};
use super::calc::{Question, Rights};
use super::catalog::Performer;
use super::place::PlaceTree;

/// The thing an action is aimed at, named by the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub kind: String,
    pub id: String,
}

/// What the rule judges. The base rights have already allowed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectCase {
    /// Who acts; for an agent, the person it acts for.
    pub person_id: Uuid,
    pub performer: Performer,
    pub permission: String,
    pub organization: Uuid,
    pub place: Uuid,
    pub subject: Subject,
}

/// There is no way to allow: a rule can only narrow what roles give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ruling {
    NoObjection,
    Refused { rule: String, reason: String },
}

/// The rule could not answer. It counts as a refusal. The text goes to the journal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the subject rule failed: {0}")]
pub struct SubjectRuleError(pub String);

/// A special rule of the project.
#[dynosaur::dynosaur(pub DynSubjectRule = dyn(box) SubjectRule)]
pub trait SubjectRule: Send + Sync {
    fn judge(
        &self,
        case: &SubjectCase,
    ) -> impl Future<Output = Result<Ruling, SubjectRuleError>> + Send;
}

impl Rights<'_> {
    /// The base rights first, then the special rule. Access needs both.
    pub async fn check_subject<R: SubjectRule + ?Sized>(
        &self,
        tree: &PlaceTree,
        question: Question<'_>,
        subject: Subject,
        rule: &R,
    ) -> Access {
        let base = self.check(tree, question);
        if matches!(base, Access::Denied(_)) {
            return base;
        }
        let case = SubjectCase {
            person_id: self.rows.person_id,
            performer: self.performer(),
            permission: question.permission.to_owned(),
            organization: self.rows.root,
            place: question.place,
            subject,
        };
        let cause = match rule.judge(&case).await {
            Ok(Ruling::NoObjection) => return base,
            Ok(Ruling::Refused { rule, reason }) => DenialCause::RefusedByRule { rule, reason },
            Err(SubjectRuleError(error)) => DenialCause::RuleFailed { error },
        };
        Access::Denied(Denial(cause))
    }
}
