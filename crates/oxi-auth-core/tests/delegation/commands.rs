//! Commands in the plainest form. Both the store and the oracle get the same ones.

pub type Id = u32;

/// Two organizations: 1 with branches 11 and 12 and point 111 under 11, and 2 with branch 21.
pub const PLACES: [(Id, &[Id]); 6] = [
    (1, &[1]),
    (11, &[1, 11]),
    (12, &[1, 12]),
    (111, &[1, 11, 111]),
    (2, &[2]),
    (21, &[2, 21]),
];
/// Place, kind and id. The first two are two candidates for one case.
pub const SUBJECTS: [(Id, &str, &str); 4] = [
    (111, "trial", "run-1"),
    (111, "trial", "run-2"),
    (12, "trial", "run-1"),
    (21, "trial", "run-1"),
];
pub const PEOPLE: [Id; 3] = [31, 32, 33];
/// Agent and its organization.
pub const AGENTS: [(Id, Id); 3] = [(41, 1), (42, 1), (43, 2)];
pub const SERVICE: Id = 51;

pub fn path_of(place: Id) -> &'static [Id] {
    let mut places = PLACES.iter();
    places.find(|(id, _)| *id == place).expect("a place").1
}

pub fn root_of(subject: usize) -> Id {
    path_of(SUBJECTS[subject].0)[0]
}

/// Who asks, as they say it themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Person(Id),
    Service,
    Agent {
        agent: Id,
        delegation: Id,
        generation: i64,
    },
    Operator,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: Id,
    pub subject: usize,
    pub person: Id,
    pub agent: Id,
    pub codes: Vec<&'static str>,
    /// The hour in which the term is over.
    pub until: i64,
    pub fresh: bool,
}

/// Number and state of the parent, and the state of the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submission {
    pub subject: usize,
    pub who: Claim,
    pub command: u8,
    pub parent: Option<(i64, u8)>,
    pub result: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Member {
    Active,
    Suspended,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Issue(Request),
    Revoke {
        subject: usize,
        delegation: Id,
        generation: i64,
        by: Claim,
    },
    Agent {
        agent: Id,
        works: bool,
    },
    Place {
        place: Id,
        open: bool,
    },
    Membership {
        person: Id,
        organization: Id,
        state: Member,
    },
    Person {
        person: Id,
        blocked: bool,
    },
    /// The person, or the service, gets or loses the role that allows everything.
    Role {
        holder: Id,
        organization: Id,
        given: bool,
    },
    Submit(Submission),
    Act {
        subject: usize,
        who: Claim,
    },
    /// `applied` receipts are known to the reader, `limit` more are read.
    CatchUp {
        subject: usize,
        who: Claim,
        applied: usize,
        limit: usize,
        spoil: Spoil,
    },
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spoil {
    Nothing,
    /// The reader has another state under the same number.
    State,
    /// The first of the read rows is lost.
    FirstRow,
}
