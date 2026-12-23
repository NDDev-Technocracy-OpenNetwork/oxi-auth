//! The service, the life of a journal line, and forgotten tables.

use std::sync::Arc;

use chrono::Duration;
use oxi_auth_core::erasure::Code;
use oxi_auth_core::erasure::{
    CoverageGap, DynErasureStep, Eraser, EraserError, ErasureJournal, ErasureStep, JournalError,
    JournalLine, JournalPage, KeepLine, MODULE_ORIGIN, Receipt, SendError, StepAnswer, StepBook,
    StepFailure, StepOrder, StepOwner, TableTreatment, Treatment, UNKNOWN_STEP, check_coverage,
    keep_line,
};

use super::support::{at, code, erasing, now_or_never, receipt, step};

/// Answers with a fixed receipt, right or wrong.
struct OneReceipt(Option<Receipt>);

impl ErasureJournal for OneReceipt {
    async fn append(&self, _line: &JournalLine) -> Result<Receipt, JournalError> {
        self.0.clone().ok_or(JournalError {
            code: code("no_answer"),
        })
    }

    async fn read(&self, _cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        Err(JournalError {
            code: code("no_answer"),
        })
    }
}

struct Named(&'static str, StepOwner);

impl ErasureStep for Named {
    fn name(&self) -> Code {
        code(self.0)
    }

    fn owner(&self) -> StepOwner {
        self.1
    }

    async fn erase(&self, _order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        Ok(StepAnswer::Done)
    }
}

fn steps(names: &[(&'static str, StepOwner)]) -> Vec<Arc<DynErasureStep<'static>>> {
    names
        .iter()
        .map(|(name, owner)| Arc::from(DynErasureStep::new_box(Named(name, *owner))))
        .collect()
}

#[test]
fn a_service_has_a_journal_and_a_step_of_the_module() {
    let silent = || OneReceipt(None);
    let (project, module) = (StepOwner::Project, StepOwner::Module);
    let made = |list: &[_]| Eraser::new(silent(), steps(list)).map(|_| ()).unwrap_err();
    assert_eq!(made(&[]), EraserError::NoModuleStep);
    assert_eq!(made(&[("search", project)]), EraserError::NoModuleStep);
    assert_eq!(
        made(&[("contacts", module), ("contacts", project)]),
        EraserError::SameName(code("contacts"))
    );
    let eraser = Eraser::new(silent(), steps(&[("contacts", module)])).unwrap();
    assert_eq!(eraser.steps(), [step("contacts", module)]);
}

#[test]
fn only_a_receipt_for_the_sent_line_permits_to_erase() {
    let (_, one) = erasing(1, &[]);
    let (_, other) = erasing(2, &[]);
    let send = |answer: Option<Receipt>| {
        let eraser = Eraser::new(
            OneReceipt(answer),
            steps(&[("contacts", StepOwner::Module)]),
        );
        now_or_never(eraser.unwrap().send(one.line()))
    };
    assert!(matches!(send(None), Err(SendError::Journal(_))));
    assert!(matches!(
        send(Some(receipt(other.line()))),
        Err(SendError::Receipt(_))
    ));
    assert_eq!(send(Some(receipt(one.line()))).unwrap(), one);
}

#[test]
fn a_step_without_code_is_a_failure() {
    let (_, line) = erasing(1, &[]);
    let known = [step("loyalty", StepOwner::Project)];
    let mut book = StepBook::new(&line);
    let order = book
        .start(&known[0].name, &line, &known, Duration::hours(1), at(25))
        .unwrap();
    let eraser = Eraser::new(OneReceipt(None), steps(&[("contacts", StepOwner::Module)])).unwrap();
    let answer = now_or_never(eraser.run(&order));
    let reason = code(UNKNOWN_STEP);
    assert_eq!(answer, Err(StepFailure { reason }));
}

#[test]
fn names_written_in_the_module_are_codes() {
    assert!(Code::new(MODULE_ORIGIN).is_ok());
    assert!(Code::new(UNKNOWN_STEP).is_ok());
}

#[test]
fn a_line_stays_while_any_copy_still_has_the_person() {
    let term = Duration::days(125);
    let day = |days: i64| at(days * 24);
    let keep = |finished, copies: Option<&[_]>, now| keep_line(finished, copies, term, now);
    let old = day(10);
    assert_eq!(keep(None, Some(&[]), day(999)), Some(KeepLine::NotFinished));
    assert_eq!(
        keep(Some(old), None, day(999)),
        Some(KeepLine::CopiesUnknown)
    );
    assert_eq!(
        keep(Some(old), Some(&[day(300), day(10), day(200)]), day(999)),
        Some(KeepLine::OlderCopy { made_at: day(10) }),
        "a copy made at the very moment counts as older"
    );
    let younger = [day(11), day(300)];
    assert_eq!(
        keep(Some(old), Some(&younger), day(134)),
        Some(KeepLine::TermOfProject { until: day(135) })
    );
    assert_eq!(keep(Some(old), Some(&younger), day(135)), None);
    assert_eq!(keep(Some(old), Some(&[]), day(135)), None);
}

#[test]
fn a_forgotten_table_is_named() {
    let treat = |table, treatment| TableTreatment {
        table,
        step: code("contacts"),
        treatment,
    };
    let personal = ["person", "contact", "audit_log"];
    let full = vec![
        treat("person", Treatment::ClearColumns(vec!["name", "language"])),
        treat("contact", Treatment::DeleteRows),
        treat("audit_log", Treatment::KeepNumber),
    ];
    assert_eq!(check_coverage(&personal, &full), []);
    let mut wrong = full[..1].to_vec();
    wrong.push(treat("person", Treatment::DeleteRows));
    wrong.push(treat("place", Treatment::DeleteRows));
    wrong.push(treat("audit_log", Treatment::ClearColumns(vec![])));
    let name = |table: &str| table.to_owned();
    assert_eq!(
        check_coverage(&personal, &wrong),
        [
            CoverageGap::Forgotten(name("contact")),
            CoverageGap::Twice(name("person")),
            CoverageGap::NotPersonal(name("place")),
            CoverageGap::NoColumns(name("audit_log")),
        ]
    );
}
