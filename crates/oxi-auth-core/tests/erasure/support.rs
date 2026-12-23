//! Short ways to make rows for the checks.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::erasure::{
    Acknowledged, Ask, By, Code, Erasure, Grace, JournalLine, KnownStep, ProjectNumbers, Receipt,
    SealWith, Stage, StepOwner,
};
use oxi_auth_core::rights::PersonStatus;
use uuid::Uuid;

pub fn code(text: &str) -> Code {
    Code::new(text).expect("a correct code")
}

pub fn id(number: u32) -> Uuid {
    Uuid::from_u128(u128::from(number))
}

pub fn at(hours: i64) -> DateTime<Utc> {
    let start = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0);
    start.single().expect("a fixed moment") + Duration::hours(hours)
}

/// Every answer in these checks is ready at once.
pub fn now_or_never<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the answer is not ready"),
    }
}

pub fn ask(person: u32) -> Ask {
    Ask {
        id: id(1000 + person),
        person: id(person),
        status: PersonStatus::Active,
        by: By::Themself { fresh: true },
        grace: Grace::Lasts(Duration::hours(24)),
        due_by: None,
        last_owner_of: Vec::new(),
    }
}

pub fn waiting(person: u32) -> Erasure {
    Erasure::request(ask(person), at(0)).expect("accepted").0
}

pub fn seal_with(person: u32, joined: &[u32]) -> SealWith {
    SealWith {
        kept: id(person),
        joined: joined.iter().copied().map(id).collect(),
        people: code("auth_reader"),
        project: [person]
            .iter()
            .chain(joined)
            .map(|who| (id(*who), numbers(*who)))
            .collect(),
    }
}

/// A joined record had its own number in telemetry.
pub fn numbers(person: u32) -> ProjectNumbers {
    BTreeMap::from([(code("telemetry_identity_id"), Some(id(900 + person)))])
}

pub fn receipt(line: &JournalLine) -> Receipt {
    Receipt {
        erasure: line.erasure(),
        line: line.digest().expect("a digest"),
        stored_at: at(25),
    }
}

pub fn acknowledged(line: &JournalLine) -> Acknowledged {
    Acknowledged::new(line.clone(), receipt(line)).expect("the same line")
}

/// A request whose line the journal has.
pub fn erasing(person: u32, joined: &[u32]) -> (Erasure, Acknowledged) {
    let mut erasure = waiting(person);
    let line = erasure
        .seal(seal_with(person, joined), at(24))
        .expect("the time has passed")
        .clone();
    let line = acknowledged(&line);
    erasure.acknowledge(line.clone()).expect("was sent");
    assert!(matches!(erasure.stage, Stage::Erasing(_)));
    (erasure, line)
}

pub fn step(name: &str, owner: StepOwner) -> KnownStep {
    KnownStep {
        name: code(name),
        owner,
        retired: false,
    }
}
