//! Keys, stored rows, events and mistakes of the caller.

use std::collections::BTreeSet;

use chrono::Duration;
use oxi_auth_core::delegation::{
    Acceptance, AcceptedResult, AcceptedState, Acting, AgentRow, AgentStatus, CommandKey,
    Delegation, EndReason, Ending, EventKind, Issue, IssueRequest, KeyError, Rejection,
    RejectionAnswer, RejectionCause, ResultCommand, StateKey, SubjectError, SubjectKey, SubjectRow,
};
use oxi_auth_core::rights::{Access, Confirmation, Source};

use super::store::{at, catalog, path, state, uuid};

fn row() -> SubjectRow {
    SubjectRow::new(path(111), "trial".to_owned(), "run-1".to_owned()).expect("a subject")
}

fn yes() -> Access {
    Access::Allowed(Source::Owner {
        assignment: uuid(900),
    })
}

fn request() -> IssueRequest {
    IssueRequest {
        id: uuid(1),
        delegator: uuid(31),
        access: yes(),
        agent: AgentRow {
            id: uuid(41),
            organization: uuid(1),
            status: AgentStatus::Active,
            times_disabled: 0,
        },
        permissions: BTreeSet::from(["work.do".to_owned()]),
        expires_at: at(10),
        confirmation: Confirmation::Absent,
    }
}

fn issue(row: &SubjectRow) -> (SubjectRow, Delegation) {
    match row.issue(&catalog(), request(), None, at(0)) {
        Ok(Issue::Issued(issued)) => (issued.subject, issued.delegation),
        other => panic!("not issued: {other:?}"),
    }
}

fn command(parent: Option<AcceptedState>) -> ResultCommand {
    ResultCommand {
        key: CommandKey::from([1; 32]),
        parent,
        result: state(1),
    }
}

fn why<T: std::fmt::Debug>(result: Result<T, Rejection>) -> RejectionCause {
    result.expect_err("refused").for_journal().clone()
}

#[test]
fn a_key_is_a_digest_and_nothing_else() {
    let digest = "0f".repeat(32);
    let key = StateKey::try_from(digest.as_str()).expect("a digest");
    assert_eq!(key.to_string(), digest);
    assert_eq!(key.as_bytes(), &[15; 32]);
    assert_eq!(
        serde_json::to_string(&key).expect("text"),
        format!("\"{digest}\"")
    );
    let long = "0".repeat(65);
    let upper = "0F".repeat(32);
    for wrong in [
        "",
        "+12025550100",
        "reader@example.org",
        &digest[1..],
        &long,
        &upper,
    ] {
        assert_eq!(
            StateKey::try_from(wrong),
            Err(KeyError::NotADigest),
            "{wrong}"
        );
        assert_eq!(
            CommandKey::try_from(wrong),
            Err(KeyError::NotADigest),
            "{wrong}"
        );
    }
}

#[test]
fn a_subject_name_has_no_room_for_a_person() {
    let key = |kind: &str, id: &str| SubjectKey::new(&path(111), kind.to_owned(), id.to_owned());
    assert!(key("trial", "019b4c1e-7a55-7c3f:A_1.2").is_ok());
    for kind in [
        "",
        "Trial",
        "a trial",
        crate::test_text::get("delegation_kind"),
        &"a".repeat(65),
    ] {
        assert_eq!(key(kind, "1"), Err(KeyError::BadKind), "{kind}");
    }
    for id in [
        "",
        "reader@example.org",
        "+12025550100",
        crate::test_text::get("short_name"),
        "a b",
        &"1".repeat(129),
    ] {
        assert_eq!(key("trial", id), Err(KeyError::BadId), "{id}");
    }
}

#[test]
fn a_broken_stored_subject_is_not_read() {
    let restore = |generation, active: Option<Delegation>, accepted| {
        let (kind, id) = ("trial".to_owned(), "run-1".to_owned());
        SubjectRow::restore(path(111), kind, id, generation, active, accepted)
    };
    let (_, good) = issue(&row());
    assert!(restore(1, Some(good.clone()), None).is_ok());
    let zero = AcceptedState {
        number: 0,
        state: state(1),
    };
    assert_eq!(restore(-1, None, None), Err(SubjectError::WrongNumber));
    assert_eq!(restore(1, None, Some(zero)), Err(SubjectError::WrongNumber));
    let ended = Delegation {
        ended: Some(Ending {
            at: at(1),
            reason: EndReason::Revoked,
        }),
        ..good.clone()
    };
    let foreign = Delegation {
        subject: SubjectKey::new(&path(12), "trial".to_owned(), "run-1".to_owned()).expect("a key"),
        ..good.clone()
    };
    for (generation, wrong) in [(1, ended), (1, foreign), (2, good)] {
        let read = restore(generation, Some(wrong), None);
        assert_eq!(read, Err(SubjectError::WrongDelegation));
    }
}

#[test]
fn numbers_never_wrap_around() {
    let last = AcceptedState {
        number: i64::MAX,
        state: state(1),
    };
    let (kind, id) = ("trial".to_owned(), "run-1".to_owned());
    let full = SubjectRow::restore(path(111), kind, id, i64::MAX, None, Some(last));
    let full = full.expect("a very old subject");
    let issued = full.issue(&catalog(), request(), None, at(0));
    assert_eq!(why(issued), RejectionCause::NumbersExhausted);
    let accepted = full.accept(command(Some(last)), &Acting::System, None, at(0));
    assert_eq!(why(accepted), RejectionCause::NumbersExhausted);
}

#[test]
fn a_wrong_row_or_a_forgotten_question_is_a_refusal() {
    let (row, delegation) = issue(&row());
    let other = IssueRequest {
        id: uuid(2),
        ..request()
    };
    let issued = row.issue(&catalog(), other, Some(&delegation), at(0));
    assert_eq!(why(issued), RejectionCause::WrongRow);

    let accepted = row.accept(command(None), &Acting::System, None, at(0));
    let Ok(Acceptance::Accepted(done)) = accepted else {
        panic!("not accepted: {accepted:?}");
    };
    let AcceptedResult { subject, receipt } = *done;
    let another = ResultCommand {
        key: CommandKey::from([2; 32]),
        ..command(None)
    };
    let mixed = subject.accept(another, &Acting::System, Some(&receipt), at(0));
    assert_eq!(why(mixed), RejectionCause::WrongRow);
    let twin = SubjectRow::new(path(111), "trial".to_owned(), "run-2".to_owned());
    let twin = twin.expect("a subject");
    let mixed = twin.accept(command(None), &Acting::System, Some(&receipt), at(0));
    assert_eq!(why(mixed), RejectionCause::WrongRow);

    let silent = Acting::Agent {
        agent: uuid(41),
        delegation: delegation.id,
        generation: 1,
        access: None,
    };
    let refusal = subject
        .may_act(&silent, at(0))
        .expect_err("nobody asked about the rights");
    assert_eq!(refusal.for_journal(), &RejectionCause::RightsNotAsked);
    assert_eq!(refusal.for_caller(), RejectionAnswer::Internal);
}

#[test]
fn an_agent_with_an_unknown_status_gets_nothing() {
    assert_eq!(AgentStatus::from("active"), AgentStatus::Active);
    assert_eq!(AgentStatus::from("disabled"), AgentStatus::Disabled);
    assert_eq!(AgentStatus::from("paused"), AgentStatus::Unrecognized);
    let mut request = request();
    request.agent.status = AgentStatus::Unrecognized;
    let issued = row().issue(&catalog(), request, None, at(0));
    assert_eq!(
        why(issued),
        RejectionCause::AgentUnavailable { agent: uuid(41) }
    );
}

#[test]
fn what_is_returned_is_what_the_storage_keeps() {
    let fine = Duration::nanoseconds(1_234_567);
    let kept = Duration::microseconds(1_234);
    let issued = row().issue(&catalog(), request(), None, at(0) + fine);
    let Ok(Issue::Issued(issued)) = issued else {
        panic!("not issued: {issued:?}");
    };
    assert_eq!(issued.delegation.issued_at, at(0) + kept);
    assert_eq!(issued.events[0].at, at(0) + kept);
    let accepted = row().accept(command(None), &Acting::System, None, at(0) + fine);
    let Ok(Acceptance::Accepted(done)) = accepted else {
        panic!("not accepted: {accepted:?}");
    };
    assert_eq!(done.receipt.accepted_at, at(0) + kept);
}

#[test]
fn an_event_carries_numbers_only_and_has_one_id_for_ever() {
    let decide = || match row().issue(&catalog(), request(), None, at(0)) {
        Ok(Issue::Issued(issued)) => issued.events,
        other => panic!("not issued: {other:?}"),
    };
    let events = decide();
    assert_eq!(events, decide(), "the same decision tells the same event");
    let EventKind::DelegationIssued { expires_at, .. } = events[0].what else {
        panic!("another event: {events:?}");
    };
    assert_eq!(expires_at, at(10));
    let text = serde_json::to_value(&events[0]).expect("an event");
    let fields: BTreeSet<&str> = text
        .as_object()
        .expect("fields")
        .keys()
        .map(String::as_str)
        .collect();
    let expected = [
        "agent",
        "at",
        "delegation",
        "delegator",
        "event",
        "expires_at",
        "generation",
        "id",
        "starts_from",
        "subject",
    ];
    assert_eq!(fields, BTreeSet::from(expected));
    assert_eq!(text["subject"]["kind"], "trial");
}
