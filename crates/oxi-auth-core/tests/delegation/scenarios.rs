//! Delegation scenarios, and the questions around them, by hand.

use oxi_auth_core::delegation::RejectionAnswer;

use super::commands::{Claim, Command, Id, Member, Request, Submission};
use super::store::{Store, accepted};

const MANAGER: Id = 31;
const COLLEAGUE: Id = 32;
const OPERATOR: Claim = Claim::Person(33);
/// Two trials of one case, and a subject of the other organization.
const TRIAL: usize = 0;
const OTHER_TRIAL: usize = 1;
const ELSEWHERE: usize = 3;

fn request(id: Id, subject: usize, person: Id, agent: Id) -> Request {
    Request {
        id,
        subject,
        person,
        agent,
        codes: vec!["work.do"],
        until: 100,
        fresh: false,
    }
}

fn agent(agent: Id, delegation: Id, generation: i64) -> Claim {
    Claim::Agent {
        agent,
        delegation,
        generation,
    }
}

fn result(who: Claim, command: u8, parent: Option<(i64, u8)>, result: u8) -> Submission {
    Submission {
        subject: TRIAL,
        who,
        command,
        parent,
        result,
    }
}

impl Store {
    fn told(&mut self, command: Command, word: &str) {
        assert_eq!(self.carry_out(&command), word, "{command:?}");
    }

    fn issued(&mut self, request: Request) {
        self.told(Command::Issue(request), "issued");
    }

    fn submitted(&mut self, submission: Submission, word: &str) {
        self.told(Command::Submit(submission), word);
    }

    fn acts(&mut self, subject: usize, who: Claim, word: &str) {
        self.told(Command::Act { subject, who }, word);
    }
}

fn revoke(subject: usize, delegation: Id, generation: i64, by: Claim) -> Command {
    Command::Revoke {
        subject,
        delegation,
        generation,
        by,
    }
}

#[test]
fn a_colleague_hands_the_case_to_another_agent() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.acts(TRIAL, agent(41, 1, 1), "may act");
    // The manager goes on working in the other organization: nothing changes here.
    store.issued(request(2, ELSEWHERE, MANAGER, 43));
    store.acts(TRIAL, agent(41, 1, 1), "may act");
    store.issued(request(3, TRIAL, COLLEAGUE, 42));
    store.acts(TRIAL, agent(41, 1, 1), "delegation_ended");
    store.acts(TRIAL, agent(42, 3, 2), "may act");
    store.acts(TRIAL, agent(43, 2, 1), "delegation_ended");
    store.acts(ELSEWHERE, agent(42, 3, 2), "delegation_ended");
}

#[test]
fn a_returned_membership_brings_no_delegation_back() {
    let around: [(Command, Command); 5] = [
        (membership(Member::Suspended), membership(Member::Active)),
        (membership(Member::Ended), membership(Member::Active)),
        (person(true), person(false)),
        (place(11, false), place(11, true)),
        (works(false), works(true)),
    ];
    for (bad, good) in around {
        let mut store = Store::default();
        store.issued(request(1, TRIAL, MANAGER, 41));
        store.issued(request(2, OTHER_TRIAL, COLLEAGUE, 42));
        store.told(bad.clone(), "done");
        store.acts(TRIAL, agent(41, 1, 1), "delegation_ended");
        store.told(good, "done");
        store.acts(TRIAL, agent(41, 1, 1), "delegation_ended");
        store.issued(request(3, TRIAL, MANAGER, 41));
        store.acts(TRIAL, agent(41, 3, 2), "may act");
        let both_places = matches!(bad, Command::Place { .. });
        let word = if both_places {
            "delegation_ended"
        } else {
            "may act"
        };
        store.acts(OTHER_TRIAL, agent(42, 2, 1), word);
    }
}

fn membership(state: Member) -> Command {
    Command::Membership {
        person: MANAGER,
        organization: 1,
        state,
    }
}

fn person(blocked: bool) -> Command {
    Command::Person {
        person: MANAGER,
        blocked,
    }
}

fn place(place: Id, open: bool) -> Command {
    Command::Place { place, open }
}

fn works(works: bool) -> Command {
    Command::Agent { agent: 41, works }
}

#[test]
fn a_membership_of_another_organization_does_not_matter() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    let elsewhere = Command::Membership {
        person: MANAGER,
        organization: 2,
        state: Member::Ended,
    };
    store.told(elsewhere, "done");
    store.acts(TRIAL, agent(41, 1, 1), "may act");
}

#[test]
fn a_late_result_of_the_earlier_agent_is_refused() {
    // The new delegation won the lock.
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.issued(request(2, TRIAL, COLLEAGUE, 42));
    store.submitted(result(agent(41, 1, 1), 1, None, 1), "delegation_ended");
    store.submitted(result(agent(42, 2, 2), 2, None, 2), "accepted");
    // The result won the lock: the new agent starts from it.
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.submitted(result(agent(41, 1, 1), 1, None, 1), "accepted");
    store.issued(request(2, TRIAL, COLLEAGUE, 42));
    assert_eq!(store.delegations[1].starts_from, Some(accepted((1, 1))));
    store.submitted(result(agent(42, 2, 2), 2, None, 2), "stale_parent");
    store.submitted(result(agent(42, 2, 2), 2, Some((1, 1)), 2), "accepted");
}

#[test]
fn a_late_revocation_touches_neither_the_newer_one_nor_the_other_trial() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.issued(request(2, OTHER_TRIAL, MANAGER, 42));
    store.issued(request(3, TRIAL, MANAGER, 42));
    let events = store.events.len();
    for _ in 0..2 {
        store.told(revoke(TRIAL, 1, 1, Claim::Person(MANAGER)), "already ended");
        // The first request comes once more as well.
        let again = Command::Issue(request(1, TRIAL, MANAGER, 41));
        store.told(again, "issue repeated");
    }
    assert_eq!(store.events.len(), events, "nothing new to tell");
    store.acts(TRIAL, agent(42, 3, 2), "may act");
    store.acts(OTHER_TRIAL, agent(42, 2, 1), "may act");
}

#[test]
fn a_repeat_gets_the_same_receipt_and_everything_else_is_refused() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    let first = result(agent(41, 1, 1), 1, None, 1);
    let (word, receipt) = store.submit(&first).expect("accepted");
    assert_eq!(word, "accepted");
    let repeat = |store: &mut Store| {
        let (word, again) = store.submit(&first).expect("repeated");
        assert_eq!((word, &again), ("result repeated", &receipt));
    };
    repeat(&mut store);
    // Two results from one parent.
    store.submitted(result(agent(41, 1, 1), 2, Some((1, 1)), 2), "accepted");
    store.submitted(result(agent(41, 1, 1), 3, Some((1, 1)), 3), "stale_parent");
    // The same key with another result or parent.
    store.submitted(Submission { result: 2, ..first }, "command_taken");
    let other_parent = Submission {
        parent: Some((2, 2)),
        ..first
    };
    store.submitted(other_parent, "command_taken");

    store.told(revoke(TRIAL, 1, 1, Claim::Person(MANAGER)), "revoked");
    store.hour = 1_000;
    repeat(&mut store);
    store.submitted(Submission { result: 2, ..first }, "delegation_ended");
    assert_eq!(store.receipts.len(), 2);
}

#[test]
fn a_repeat_from_somebody_else_is_a_conflict_and_shows_nothing() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    let first = result(agent(41, 1, 1), 1, None, 1);
    store.submitted(first, "accepted");
    // The same agent, but under a newer delegation.
    store.issued(request(2, TRIAL, MANAGER, 41));
    for who in [agent(41, 2, 2), OPERATOR, Claim::Service, Claim::Operator] {
        let refusal = store
            .submit(&Submission { who, ..first })
            .expect_err("a conflict");
        assert_eq!(refusal.for_caller(), RejectionAnswer::CommandConflict);
        let seen = serde_json::to_string(&refusal.for_caller()).expect("an answer");
        assert_eq!(seen, r#"{"rejection":"command_conflict"}"#);
    }
    // Whoever may not work here does not even learn that the key is taken.
    let role = Command::Role {
        holder: 33,
        organization: 1,
        given: false,
    };
    store.told(role, "done");
    store.submitted(
        Submission {
            who: OPERATOR,
            ..first
        },
        "access_denied",
    );
}

#[test]
fn the_third_agent_starts_from_what_was_really_last() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.submitted(result(agent(41, 1, 1), 1, None, 1), "accepted");
    store.issued(request(2, TRIAL, MANAGER, 42));
    store.submitted(result(OPERATOR, 2, Some((1, 1)), 2), "accepted");
    store.told(revoke(TRIAL, 2, 2, Claim::Person(COLLEAGUE)), "revoked");
    store.submitted(result(Claim::Service, 3, Some((2, 2)), 3), "accepted");
    store.issued(request(3, TRIAL, MANAGER, 41));
    let third = store.subject(TRIAL).active().cloned().expect("it works");
    assert_eq!(
        (third.generation, third.starts_from),
        (3, Some(accepted((3, 3))))
    );
    let event = serde_json::to_value(store.events.last()).expect("an event");
    assert_eq!(event["event"], "delegation_issued");
    assert_eq!(event["starts_from"]["number"], 3);
    let numbers: Vec<i64> = store
        .receipts
        .iter()
        .map(|receipt| receipt.number)
        .collect();
    assert_eq!(numbers, [1, 2, 3]);
    store.submitted(result(agent(41, 3, 3), 4, Some((3, 3)), 1), "accepted");
}

#[test]
fn the_answer_of_an_operator_does_not_stop_the_agent() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.submitted(result(agent(41, 1, 1), 1, None, 1), "accepted");
    store.submitted(result(OPERATOR, 2, Some((1, 1)), 2), "accepted");
    let late = result(agent(41, 1, 1), 3, Some((1, 1)), 3);
    let refusal = store.submit(&late).expect_err("the state has moved on");
    let last = Some(accepted((2, 2)));
    assert_eq!(refusal.for_caller(), RejectionAnswer::StaleParent { last });
    let rebased = Submission {
        parent: Some((2, 2)),
        ..late
    };
    store.submitted(rebased, "accepted");
}

#[test]
fn of_two_first_results_one_wins_and_a_first_one_names_no_parent() {
    let mut store = Store::default();
    store.submitted(result(OPERATOR, 1, Some((1, 1)), 2), "stale_parent");
    store.submitted(result(OPERATOR, 2, None, 1), "accepted");
    store.submitted(result(Claim::Service, 3, None, 1), "stale_parent");
    assert_eq!(store.receipts.len(), 1);
}

#[test]
fn a_return_to_an_earlier_state_does_not_let_a_late_result_in() {
    let mut store = Store::default();
    store.submitted(result(OPERATOR, 1, None, 1), "accepted");
    store.submitted(result(OPERATOR, 2, Some((1, 1)), 2), "accepted");
    store.submitted(result(OPERATOR, 3, Some((2, 2)), 1), "accepted");
    // The state is the same as at the start, the place in the chain is not.
    store.submitted(result(Claim::Service, 4, Some((1, 1)), 3), "stale_parent");
    store.submitted(result(Claim::Service, 4, Some((3, 1)), 3), "accepted");
}

#[test]
fn a_term_is_over_exactly_at_its_moment_without_an_event() {
    let mut store = Store::default();
    let until = 2;
    store.issued(Request {
        until,
        ..request(1, TRIAL, MANAGER, 41)
    });
    store.hour = 1;
    store.acts(TRIAL, agent(41, 1, 1), "may act");
    store.hour = until;
    store.acts(TRIAL, agent(41, 1, 1), "delegation_expired");
    store.submitted(result(agent(41, 1, 1), 1, None, 1), "delegation_expired");
    assert_eq!(store.events.len(), 1);
    store.issued(request(2, TRIAL, MANAGER, 41));
    assert_eq!(
        store.events.len(),
        3,
        "the expired one is replaced like any other"
    );
}

#[test]
fn rights_are_live_and_a_role_that_came_back_works_again() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    let role = |given| Command::Role {
        holder: MANAGER,
        organization: 1,
        given,
    };
    store.told(role(false), "done");
    store.acts(TRIAL, agent(41, 1, 1), "access_denied");
    store.told(role(true), "done");
    store.acts(TRIAL, agent(41, 1, 1), "may act");
}

#[test]
fn a_signature_is_delegated_only_after_a_confirmation() {
    let mut store = Store::default();
    let sign = |fresh| {
        Command::Issue(Request {
            codes: vec!["work.finish"],
            fresh,
            ..request(1, TRIAL, MANAGER, 41)
        })
    };
    store.told(sign(false), "confirmation_required");
    store.told(sign(true), "issued");
    // The retry after a lost answer comes later, when the confirmation is not fresh any more.
    store.told(sign(false), "issue repeated");
}

#[test]
fn only_the_agent_itself_and_people_with_a_right_revoke() {
    let mut store = Store::default();
    store.issued(request(1, TRIAL, MANAGER, 41));
    store.issued(request(2, OTHER_TRIAL, MANAGER, 42));
    store.told(revoke(TRIAL, 1, 1, agent(42, 2, 1)), "not_for_agents");
    store.told(revoke(TRIAL, 1, 2, Claim::Service), "delegation_not_found");
    store.told(revoke(TRIAL, 2, 1, Claim::Service), "delegation_not_found");
    store.told(revoke(TRIAL, 1, 1, agent(41, 1, 1)), "revoked");
    store.told(revoke(TRIAL, 1, 1, Claim::Service), "already ended");
}
