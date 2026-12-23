//! The words of a history. People, documents and texts are small numbers, time is in hours.

pub const PEOPLE: usize = 4;
pub const DOCUMENTS: usize = 2;
pub const LANGUAGES: [&str; 3] = ["kk", "ru", "en"];
/// How long an unfinished registration waits.
pub const WAITS: i64 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Oneself,
    /// Another person, until this hour.
    For {
        parent: usize,
        until: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accept {
    pub request: u32,
    pub document: usize,
    pub version: usize,
    pub language: usize,
    pub who: Who,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Optional,
    Mandatory,
    NotNow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    Person,
    Representative,
    Anyone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Publish {
        document: usize,
        again: bool,
        /// Hours until it comes into force.
        delay: i64,
        lasts_days: Option<u32>,
        /// How many languages are ready.
        languages: usize,
    },
    Translate {
        document: usize,
        version: usize,
        language: usize,
        /// Another text than the one that may be there already.
        other: bool,
    },
    Accept {
        person: usize,
        what: Accept,
    },
    Withdraw {
        person: usize,
        request: u32,
        document: usize,
        who: Who,
        rule: Rule,
    },
    /// Accept before the account. A browser is an unfinished registration.
    AcceptEarly {
        browser: usize,
        what: Accept,
    },
    Claim {
        person: usize,
        browser: usize,
        /// With the secret of another registration.
        wrong_secret: bool,
    },
    Join {
        kept: usize,
        joined: usize,
    },
    /// Undo the last joining.
    Separate,
    Due {
        person: usize,
        whose: Whose,
        /// Which of the documents are mandatory.
        mandatory: [bool; DOCUMENTS],
    },
    Wait {
        hours: i64,
    },
}
