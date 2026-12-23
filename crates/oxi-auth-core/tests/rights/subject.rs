//! A special rule of the project only narrows, and its failure is a refusal.

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use oxi_auth_core::rights::{
    Access, Confirmation, DenialAnswer, DenialCause, DynSubjectRule, Question, Rights, Ruling,
    Subject, SubjectCase, SubjectRule, SubjectRuleError,
};

use super::adapter::{now, uuid};
use super::world::{ENDLESS, Id, World};

/// The rules here answer at once, so one poll is enough.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the rule did not answer at once"),
    }
}

/// "A closed case is edited only by its lead": case `closed` is led by person 8.
#[derive(Default)]
struct ClosedCase {
    judged: Mutex<Vec<SubjectCase>>,
}

impl SubjectRule for ClosedCase {
    async fn judge(&self, case: &SubjectCase) -> Result<Ruling, SubjectRuleError> {
        self.judged.lock().expect("the list").push(case.clone());
        match case.subject.id.as_str() {
            "open" => Ok(Ruling::NoObjection),
            "closed" if case.person_id == uuid(8) => Ok(Ruling::NoObjection),
            "closed" => Ok(Ruling::Refused {
                rule: "closed-case".to_owned(),
                reason: "only the lead edits it".to_owned(),
            }),
            _ => Err(SubjectRuleError("no such case".to_owned())),
        }
    }
}

fn ask<R: SubjectRule + ?Sized>(rule: &R, person: Id, code: &str, case: &str) -> Access {
    let mut world = World::new();
    world.spot(1, None);
    world.role(1, &["cases.edit"]);
    world.give(7, 1, 1, ENDLESS);
    world.give(8, 1, 1, ENDLESS);
    let (catalog, rows, tree) = (world.catalog(), world.rows(person, 1), world.tree(1));
    let question = Question {
        permission: code,
        place: uuid(1),
        confirmation: Confirmation::Absent,
    };
    let subject = Subject {
        kind: "case".to_owned(),
        id: case.to_owned(),
    };
    let rights = Rights::of_member(&catalog, &rows, now());
    ready(rights.check_subject(&tree, question, subject, rule))
}

fn cause(access: Access) -> DenialCause {
    match access {
        Access::Denied(denial) => {
            assert_eq!(denial.for_caller(), DenialAnswer::SubjectRefused);
            denial.for_journal().clone()
        }
        Access::Allowed(source) => panic!("allowed by {source:?}"),
    }
}

#[test]
fn the_rule_narrows() {
    let rule = ClosedCase::default();
    assert!(matches!(
        ask(&rule, 7, "cases.edit", "open"),
        Access::Allowed(_)
    ));
    assert!(matches!(
        ask(&rule, 8, "cases.edit", "closed"),
        Access::Allowed(_)
    ));
    let refused = cause(ask(&rule, 7, "cases.edit", "closed"));
    assert!(matches!(refused, DenialCause::RefusedByRule { rule, .. } if rule == "closed-case"));
}

#[test]
fn a_failure_of_the_rule_is_a_refusal() {
    let failed = cause(ask(&ClosedCase::default(), 7, "cases.edit", "lost"));
    let error = "no such case".to_owned();
    assert_eq!(failed, DenialCause::RuleFailed { error });
}

#[test]
fn the_rule_cannot_widen_and_is_not_even_asked() {
    let rule = ClosedCase::default();
    let access = ask(&rule, 8, "cases.approve", "closed");
    let Access::Denied(denial) = access else {
        panic!("the lead has no such permission");
    };
    assert_eq!(denial.for_caller(), DenialAnswer::PermissionMissing);
    assert!(rule.judged.lock().expect("the list").is_empty());
}

#[test]
fn the_rule_may_be_chosen_at_run_time() {
    let rule = ClosedCase::default();
    let rule: &DynSubjectRule<'_> = DynSubjectRule::from_ref(&rule);
    assert!(matches!(
        ask(rule, 7, "cases.edit", "open"),
        Access::Allowed(_)
    ));
    assert!(matches!(
        ask(rule, 7, "cases.edit", "lost"),
        Access::Denied(_)
    ));
}
