//! The requirements, told as stories.

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::consent::{
    Acceptance, Consents, Demand, Document, DocumentKey, Dossier, DossierId, Entry, Language, Link,
    NewVersion, Pending, PendingAcceptance, PendingSecret, Proof, ProofError, Published, Refusal,
    Speaker, Text, TextDigest, TextLink, VersionLabel, Weight, WhoseWord, Why, Withdrawal,
    WithdrawalRequest, WithdrawalRule, links_to_delete,
};
use uuid::Uuid;

use super::store::{at, code};

const POLICY: &str = include_str!("../../../../tests/i18n/policy.txt");
const POLICY_RU: &str = include_str!("../../../../tests/i18n/policy_ru.txt");

fn text(language: &str, content: &str) -> Text {
    Text {
        language: Language::new(language).unwrap(),
        digest: TextDigest::of(content.as_bytes()),
        link: TextLink::new(format!("https://example.org/{language}")).unwrap(),
    }
}

fn new(label: &str, from: i64, accept_again: bool) -> NewVersion {
    NewVersion {
        label: VersionLabel::new(label).unwrap(),
        in_force_from: at(from),
        accept_again,
        lasts_days: None,
        texts: vec![
            text("kk", &format!("{POLICY} {label}")),
            text("ru", &format!("{POLICY_RU} {label}")),
        ],
    }
}

fn with(document: &Document, version: NewVersion) -> Document {
    let Ok(Published::New(version)) = document.publish(version) else {
        panic!("a good version");
    };
    let mut versions = document.versions().to_vec();
    versions.push(version);
    Document::load(document.key().clone(), versions).unwrap()
}

fn policy() -> Document {
    let key = DocumentKey {
        organization: None,
        code: code("privacy_policy"),
    };
    with(&Document::empty(key), new("1", 0, true))
}

/// One record of a person: its dossier with everything written so far.
#[derive(Clone)]
struct Reader(Dossier);

impl Reader {
    fn new() -> Self {
        Self(Dossier::empty(DossierId::generate()))
    }

    fn alone(&self) -> Consents {
        Consents::new(self.0.clone(), vec![])
    }

    fn joined_with(&self, other: &Self) -> Consents {
        Consents::new(self.0.clone(), vec![other.0.clone()])
    }

    /// Take the rows of this dossier.
    fn write(&mut self, entries: &[Entry]) {
        let own = entries.iter().filter(|entry| entry.dossier == self.0.id());
        let rows = self.0.entries().iter().chain(own).cloned().collect();
        self.0 = Dossier::load(self.0.id(), rows).unwrap();
    }

    fn accept(&mut self, document: &Document, version: i64, now: DateTime<Utc>) {
        let rows = self.alone().accept(document, &yes(version), now).unwrap();
        self.write(&rows.entries);
    }

    fn withdraw(&mut self, document: &Document, now: DateTime<Utc>) {
        let answer = self
            .alone()
            .withdraw(document.key(), &no(), &WithdrawalRule::Optional, now);
        let Ok(Withdrawal::Optional(rows)) = answer else {
            panic!("{answer:?}");
        };
        self.write(&rows.entries);
    }
}

fn yes(version: i64) -> Acceptance {
    Acceptance {
        request: Uuid::new_v4(),
        version,
        language: Language::new("kk").unwrap(),
        method: code("checkbox_web"),
        speaker: Speaker::Person,
    }
}

fn no() -> WithdrawalRequest {
    WithdrawalRequest {
        request: Uuid::new_v4(),
        method: code("button_app"),
        speaker: Speaker::Person,
    }
}

/// Why the document is asked for, or `None`.
fn asked(consents: &Consents, document: &Document, whose: WhoseWord, now: i64) -> Option<Why> {
    let demands = [Demand {
        document: document.key().clone(),
        weight: Weight::Mandatory,
        whose,
    }];
    let documents = [document.clone()];
    let due = consents.due(&demands, &documents, at(now)).unwrap();
    assert_eq!(due.lets_in(), due.mandatory.is_empty());
    due.mandatory.first().map(|ask| ask.why)
}

#[test]
fn consent_before_the_registration_finds_the_account_once() {
    let document = policy();
    let secret = PendingSecret::generate();
    let mut pending = Pending::begin(secret.key(), at(1), Duration::hours(24)).unwrap();
    let Ok(PendingAcceptance::New(entry)) = pending.accept(&secret, &document, &yes(1), at(1))
    else {
        panic!("accepted before the account");
    };
    pending.entries.push(entry);

    let org = Uuid::now_v7();
    let mut reader = Reader::new();
    let stranger = PendingSecret::generate();
    let refused = reader.alone().claim(&pending, &stranger, org, at(2));
    assert_eq!(refused, Err(Refusal::NothingPending));

    let entries = reader.alone().claim(&pending, &secret, org, at(2)).unwrap();
    reader.write(&entries);
    assert_eq!(
        asked(&reader.alone(), &document, WhoseWord::Person, 2),
        None
    );
    assert_eq!((entries[0].at, entries[0].linked_at), (at(1), Some(at(2))));

    // The rows were left behind by a mistake: the same consent is not given twice.
    assert_eq!(
        reader.alone().claim(&pending, &secret, org, at(3)),
        Ok(vec![])
    );
    let late = Reader::new().alone().claim(&pending, &secret, org, at(25));
    assert_eq!(late, Err(Refusal::NothingPending));
}

#[test]
fn pending_consent_of_one_organization_cannot_be_mixed_or_claimed_in_another() {
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let doc_for = |org: Uuid| {
        let key = DocumentKey {
            organization: Some(org),
            code: code("promo"),
        };
        with(&Document::empty(key), new("1", 0, true))
    };
    let doc_a = doc_for(org_a);
    let doc_b = doc_for(org_b);
    let secret = PendingSecret::generate();
    let mut pending = Pending::begin(secret.key(), at(1), Duration::hours(24)).unwrap();
    let Ok(PendingAcceptance::New(entry)) = pending.accept(&secret, &doc_b, &yes(1), at(1)) else {
        panic!("org_b early consent");
    };
    pending.entries.push(entry);

    // Mixing org_a onto org_b's secret looks like nothing pending.
    assert_eq!(
        pending.accept(&secret, &doc_a, &yes(1), at(1)),
        Err(Refusal::NothingPending)
    );
    // Claiming org_b's pending consent from org_a looks like nothing pending.
    let reader = Reader::new();
    assert_eq!(
        reader.alone().claim(&pending, &secret, org_a, at(2)),
        Err(Refusal::NothingPending)
    );
    // Claiming in org_b succeeds.
    assert_eq!(
        reader
            .alone()
            .claim(&pending, &secret, org_b, at(2))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn an_old_consent_from_before_the_sign_in_does_not_undo_a_withdrawal() {
    let document = policy();
    let mut reader = Reader::new();
    reader.accept(&document, 1, at(0));

    let secret = PendingSecret::generate();
    let mut pending = Pending::begin(secret.key(), at(1), Duration::hours(24)).unwrap();
    if let Ok(PendingAcceptance::New(entry)) = pending.accept(&secret, &document, &yes(1), at(1)) {
        pending.entries.push(entry);
    }
    reader.withdraw(&document, at(2));
    let entries = reader
        .alone()
        .claim(&pending, &secret, Uuid::now_v7(), at(3))
        .unwrap();
    reader.write(&entries);
    let why = asked(&reader.alone(), &document, WhoseWord::Person, 3);
    assert_eq!(why, Some(Why::Withdrawn));
}

#[test]
fn a_new_version_is_asked_for_and_a_corrected_misprint_is_not() {
    let mut reader = Reader::new();
    let first = policy();
    reader.accept(&first, 1, at(0));

    let corrected = with(&first, new("1.1", 5, false));
    assert_eq!(
        asked(&reader.alone(), &corrected, WhoseWord::Person, 6),
        None
    );
    // Newcomers get the corrected text.
    let due = [corrected.clone()];
    let demand = [Demand {
        document: first.key().clone(),
        weight: Weight::Optional,
        whose: WhoseWord::Person,
    }];
    let newcomer = Reader::new().alone();
    let asks = newcomer.due(&demand, &due, at(6)).unwrap().optional;
    assert_eq!(
        (asks[0].version.number, asks[0].why),
        (2, Why::NeverAccepted)
    );

    let renewed = with(&corrected, new("2", 10, true));
    assert_eq!(asked(&reader.alone(), &renewed, WhoseWord::Person, 9), None);
    let why = asked(&reader.alone(), &renewed, WhoseWord::Person, 10);
    assert_eq!(why, Some(Why::NewVersion));
    // The page with the old text was still open.
    let late = reader.alone().accept(&renewed, &yes(2), at(10));
    assert_eq!(late, Err(Refusal::OutdatedVersion { current: 3 }));
    // Whoever accepted in advance is not asked.
    let mut early = Reader::new();
    early.accept(&renewed, 3, at(9));
    assert_eq!(asked(&early.alone(), &renewed, WhoseWord::Person, 10), None);
}

#[test]
fn taking_back_a_mandatory_consent_is_another_answer() {
    let document = policy();
    let mut reader = Reader::new();
    let consents = reader.alone();
    let nothing = consents.withdraw(document.key(), &no(), &WithdrawalRule::Mandatory, at(0));
    assert_eq!(nothing, Ok(Withdrawal::NothingStands));

    let first = yes(1);
    let rows = consents.accept(&document, &first, at(0)).unwrap();
    reader.write(&rows.entries);
    let consents = reader.alone();
    let unpaid = WithdrawalRule::NotNow(code("unpaid_loans"));
    let reason = code("unpaid_loans");
    assert_eq!(
        consents.withdraw(document.key(), &no(), &unpaid, at(1)),
        Err(Refusal::WithdrawalNotNow { reason })
    );
    let answer = consents.withdraw(document.key(), &no(), &WithdrawalRule::Mandatory, at(1));
    let Ok(Withdrawal::Mandatory(rows)) = answer else {
        panic!("{answer:?}");
    };
    reader.write(&rows.entries);

    // A retry of the first acceptance was on its way all the time.
    let retry = reader.alone().accept(&document, &first, at(2)).unwrap();
    assert!(retry.repeated);
    let why = asked(&reader.alone(), &document, WhoseWord::Person, 2);
    assert_eq!(why, Some(Why::Withdrawn));
    // Accepted again: three rows, nothing rewritten.
    reader.accept(&document, 1, at(3));
    assert_eq!(
        asked(&reader.alone(), &document, WhoseWord::Person, 3),
        None
    );
    assert_eq!(reader.0.entries().len(), 3);
}

#[test]
fn a_clock_that_went_back_does_not_lose_a_withdrawal() {
    let document = policy();
    let mut reader = Reader::new();
    reader.accept(&document, 1, at(10));
    reader.withdraw(&document, at(5));
    let why = asked(&reader.alone(), &document, WhoseWord::Person, 11);
    assert_eq!(why, Some(Why::Withdrawn));
    reader.accept(&document, 1, at(4));
    assert_eq!(
        asked(&reader.alone(), &document, WhoseWord::Person, 4),
        None
    );
}

#[test]
fn a_parent_decides_until_the_child_grows_up() {
    let document = policy();
    let (parent, mut child) = (Reader::new(), Reader::new());
    let by_parent = Acceptance {
        speaker: Speaker::Representative {
            dossier: parent.0.id(),
            basis: code("parent"),
            until: at(100),
        },
        ..yes(1)
    };
    let rows = child.alone().accept(&document, &by_parent, at(1)).unwrap();
    child.write(&rows.entries);
    for (whose, now, why) in [
        (WhoseWord::Representative, 99, None),
        (WhoseWord::Anyone, 99, None),
        (WhoseWord::Person, 99, Some(Why::OtherSpeaker)),
        (WhoseWord::Person, 100, Some(Why::Ended)),
    ] {
        assert_eq!(asked(&child.alone(), &document, whose, now), why, "{now}");
    }
    // The parent has no say any more, the child has.
    let again = Acceptance {
        request: Uuid::new_v4(),
        ..by_parent.clone()
    };
    let late = child.alone().accept(&document, &again, at(100));
    assert_eq!(late, Err(Refusal::RepresentationEnded));
    child.accept(&document, 1, at(100));
    assert_eq!(
        asked(&child.alone(), &document, WhoseWord::Person, 100),
        None
    );
    assert_eq!(
        parent.alone().accept(&document, &by_parent, at(1)),
        Err(Refusal::OwnRepresentative)
    );

    // The proof says on what basis, and names nobody.
    let proof = Proof::of(&child.0.entries()[0], &document).unwrap();
    assert_eq!(proof.representation, Some((code("parent"), at(100))));
    let told = serde_json::to_string(&proof).unwrap();
    assert!(!told.contains(&parent.0.id().as_uuid().to_string()));
}

#[test]
fn a_teenager_and_a_parent_agree_both() {
    let document = policy();
    let (parent, mut teenager) = (Reader::new(), Reader::new());
    let demands = [WhoseWord::Person, WhoseWord::Representative].map(|whose| Demand {
        document: document.key().clone(),
        weight: Weight::Mandatory,
        whose,
    });
    let documents = [document.clone()];
    let missing = |teenager: &Reader| {
        let consents = teenager.alone();
        let due = consents.due(&demands, &documents, at(2)).unwrap();
        let asks: Vec<WhoseWord> = due.mandatory.iter().map(|ask| ask.whose).collect();
        asks
    };
    teenager.accept(&document, 1, at(1));
    assert_eq!(missing(&teenager), [WhoseWord::Representative]);
    let by_parent = Acceptance {
        speaker: Speaker::Representative {
            dossier: parent.0.id(),
            basis: code("parent"),
            until: at(100),
        },
        ..yes(1)
    };
    let rows = teenager
        .alone()
        .accept(&document, &by_parent, at(1))
        .unwrap();
    teenager.write(&rows.entries);
    assert_eq!(missing(&teenager), []);
}

#[test]
fn undoing_a_merge_does_not_bring_a_withdrawn_consent_back() {
    let document = policy();
    let (mut kept, mut joined) = (Reader::new(), Reader::new());
    kept.accept(&document, 1, at(0));
    joined.accept(&document, 1, at(0));

    let both = kept.joined_with(&joined);
    let answer = both.withdraw(document.key(), &no(), &WithdrawalRule::Optional, at(5));
    let Ok(Withdrawal::Optional(rows)) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(rows.entries.len(), 2);
    kept.write(&rows.entries);
    joined.write(&rows.entries);
    for record in [&kept, &joined] {
        let why = asked(&record.alone(), &document, WhoseWord::Person, 6);
        assert_eq!(why, Some(Why::Withdrawn));
    }

    // Accepted while joined: it was said under the kept record and stays there.
    let rows = kept
        .joined_with(&joined)
        .accept(&document, &yes(1), at(7))
        .unwrap();
    kept.write(&rows.entries);
    assert_eq!(
        asked(&kept.joined_with(&joined), &document, WhoseWord::Person, 7),
        None
    );
    assert_eq!(asked(&kept.alone(), &document, WhoseWord::Person, 8), None);
    let why = asked(&joined.alone(), &document, WhoseWord::Person, 8);
    assert_eq!(why, Some(Why::Withdrawn));
}

#[test]
fn of_two_joined_records_the_later_word_counts() {
    let document = policy();
    let (mut kept, mut joined) = (Reader::new(), Reader::new());
    kept.accept(&document, 1, at(3));
    joined.accept(&document, 1, at(1));
    joined.withdraw(&document, at(5));
    let both = kept.joined_with(&joined);
    assert_eq!(
        asked(&both, &document, WhoseWord::Person, 6),
        Some(Why::Withdrawn)
    );
    // Before the merge and after its undo the kept record stands by itself.
    assert_eq!(asked(&kept.alone(), &document, WhoseWord::Person, 6), None);
    // Asked now, the person withdraws under the kept record as well.
    let answer = both.withdraw(document.key(), &no(), &WithdrawalRule::Optional, at(6));
    assert!(matches!(answer, Ok(Withdrawal::Optional(rows)) if rows.entries.len() == 1));
    // The clock went back: the acceptance would look older than the withdrawal.
    let behind = both.accept(&document, &yes(1), at(4));
    assert_eq!(behind, Err(Refusal::ClockBehind { until: at(5) }));
}

#[test]
fn after_an_erasure_the_consent_is_there_and_the_person_is_not() {
    let document = policy();
    let mut reader = Reader::new();
    reader.accept(&document, 1, at(0));
    let person = Uuid::now_v7();
    let mut links = vec![Link {
        person,
        dossier: reader.0.id(),
    }];
    let erased = links_to_delete(&links, &[person]);
    links.retain(|link| !erased.contains(link));
    assert!(links.is_empty());
    let rows = serde_json::to_string(reader.0.entries()).unwrap();
    assert!(!rows.contains(&person.to_string()));
    let proof = Proof::of(&reader.0.entries()[0], &document).unwrap();
    assert!(proof.is_of(format!("{POLICY} 1").as_bytes()));
}

#[test]
fn a_proof_holds_the_very_text_and_notices_another_one() {
    let document = policy();
    let mut reader = Reader::new();
    reader.accept(&document, 1, at(0));
    let entry = &reader.0.entries()[0];
    let proof = Proof::of(entry, &document).unwrap();
    assert_eq!(proof.language.as_str(), "kk");
    assert!(!proof.is_of(format!("{POLICY_RU} 1").as_bytes()));
    assert!(!proof.is_of(format!("{POLICY} 1 ").as_bytes()));

    let mut versions = document.versions().to_vec();
    versions[0].texts[0] = text("kk", "somebody has rewritten it");
    let rewritten = Document::load(document.key().clone(), versions).unwrap();
    assert_eq!(Proof::of(entry, &rewritten), Err(ProofError::TextDiffers));

    reader.withdraw(&document, at(1));
    let last = &reader.0.entries()[1];
    assert_eq!(Proof::of(last, &document), Err(ProofError::Withdrawal));
}

#[test]
fn every_organization_is_agreed_with_on_its_own() {
    let [first, second] = [Uuid::now_v7(), Uuid::now_v7()].map(|organization| {
        let key = DocumentKey {
            organization: Some(organization),
            code: code("privacy_policy"),
        };
        with(&Document::empty(key), new("1", 0, true))
    });
    let mut reader = Reader::new();
    reader.accept(&first, 1, at(0));
    assert_eq!(asked(&reader.alone(), &first, WhoseWord::Person, 1), None);
    let why = asked(&reader.alone(), &second, WhoseWord::Person, 1);
    assert_eq!(why, Some(Why::NeverAccepted));
    let entry = &reader.0.entries()[0];
    assert_eq!(Proof::of(entry, &second), Err(ProofError::OtherDocument));
}

#[test]
fn a_document_nobody_has_published_stops_the_sign_in() {
    let demands = [Demand {
        document: policy().key().clone(),
        weight: Weight::Optional,
        whose: WhoseWord::Person,
    }];
    let reader = Reader::new().alone();
    assert!(reader.due(&demands, &[], at(0)).is_err());
    let empty = [Document::empty(policy().key().clone())];
    assert!(reader.due(&demands, &empty, at(0)).is_err());
    // Published, but not in force yet: nobody is asked before the day.
    let document = [with(&empty[0], new("1", 5, true))];
    let due = reader.due(&demands, &document, at(4)).unwrap();
    assert!(due.optional.is_empty() && due.lets_in());
    assert_eq!(
        reader
            .due(&demands, &document, at(5))
            .unwrap()
            .optional
            .len(),
        1
    );
}
