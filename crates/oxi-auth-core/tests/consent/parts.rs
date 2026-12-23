//! Values and rules of single parts.

use chrono::Duration;
use oxi_auth_core::consent::{
    Acceptance, Code, Consents, Document, Dossier, DossierId, Entry, Language, MAX_PENDING_DAYS,
    MAX_PENDING_ENTRIES, Pending, PendingAcceptance, PendingSecret, PublishError, Refusal, Speaker,
    TextDigest, TextLink, VersionLabel,
};
use uuid::Uuid;

use super::commands::{Accept, Command, Who};
use super::history::people;
use super::store::{Store, at, key, text};

#[test]
fn words_take_no_sentences_and_no_personal_data() {
    for good in ["privacy_policy", "parent", "a", "checkbox-web2"] {
        assert_eq!(Code::new(good).unwrap().as_str(), good);
    }
    for bad in [
        "",
        "Parent",
        "2nd",
        crate::test_text::get("consent_code"),
        "a b",
        "unit@consent.test",
        "+12025550100",
        &"a".repeat(65),
    ] {
        assert!(Code::new(bad).is_err(), "{bad}");
        assert!(serde_json::from_value::<Code>(bad.into()).is_err(), "{bad}");
    }
    for good in ["1", "2.1", "2026-12-01", "v3_final"] {
        assert!(VersionLabel::new(good).is_ok(), "{good}");
    }
    for bad in ["", "1 ", "V1", crate::test_text::get("version_label")] {
        assert!(VersionLabel::new(bad).is_err(), "{bad}");
    }
    for good in ["kk", "ru", "kk-Cyrl", "zh-Hans-CN", "yue"] {
        assert!(Language::new(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "k",
        "KK",
        "kk-",
        "kk_KZ",
        "-kk",
        crate::test_text::get("language_name"),
        "kk-x",
        "abcd",
    ] {
        assert!(Language::new(bad).is_err(), "{bad}");
    }
    assert!(TextLink::new("s3:policies/1/kk").is_ok());
    for bad in [
        "",
        "a b",
        crate::test_text::get("document_url"),
        &"a".repeat(1025),
    ] {
        assert!(TextLink::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_digest_is_sha256_and_reads_back() {
    // SHA-256 of an empty text, FIPS 180-4.
    let empty = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";
    assert_eq!(TextDigest::of(b"").to_string(), empty);
    let read: TextDigest = serde_json::from_value(empty.into()).unwrap();
    assert_eq!(read, TextDigest::of(b""));
    for bad in ["", "47DEQpj8", &format!("{empty}="), &format!("{empty}AA")] {
        assert!(serde_json::from_value::<TextDigest>(bad.into()).is_err());
    }
}

/// A person with an acceptance and a withdrawal, as rows.
fn rows() -> (DossierId, Vec<Entry>, Store) {
    let mut store = Store::with(people());
    for command in [
        Command::Publish {
            document: 0,
            again: true,
            delay: 0,
            lasts_days: None,
            languages: 1,
        },
        Command::Accept {
            person: 0,
            what: Accept {
                request: 1,
                document: 0,
                version: 1,
                language: 0,
                who: Who::Oneself,
            },
        },
        Command::Withdraw {
            person: 0,
            request: 2,
            document: 0,
            who: Who::Oneself,
            rule: super::commands::Rule::Optional,
        },
    ] {
        store.carry_out(&command);
    }
    (store.entries[0].dossier, store.entries.clone(), store)
}

#[test]
fn a_dossier_with_a_missing_or_foreign_row_is_not_read() {
    let (id, whole, _) = rows();
    assert_eq!(whole.len(), 2);
    let mut reversed = whole.clone();
    reversed.reverse();
    assert_eq!(Dossier::load(id, reversed).unwrap().entries(), whole);

    let without_first = vec![whole[1].clone()];
    let mut foreign = whole.clone();
    foreign[1].dossier = DossierId::generate();
    let mut same_number = whole.clone();
    same_number[1].number = 1;
    let mut same_request = whole.clone();
    same_request[1].request = whole[0].request;
    for broken in [without_first, foreign, same_number, same_request] {
        assert!(Dossier::load(id, broken).is_err());
    }
}

/// The columns of a row are enough to read it back.
#[test]
fn an_entry_survives_the_storage() {
    let (_, whole, _) = rows();
    for entry in whole {
        let row = serde_json::to_value(&entry).unwrap();
        assert_eq!(serde_json::from_value::<Entry>(row).unwrap(), entry);
    }
}

#[test]
fn a_record_joined_to_itself_is_read_once() {
    let (id, whole, mut store) = rows();
    let own = Dossier::load(id, whole).unwrap();
    let twice = Consents::new(own.clone(), vec![own.clone(), own]);
    assert_eq!(twice, store.consents(0));
}

#[test]
fn a_published_version_never_changes() {
    let (_, _, store) = rows();
    let document = store.document(0);
    let stored = document.versions()[0].clone();
    let again = |change: fn(&mut oxi_auth_core::consent::NewVersion)| {
        let mut new = oxi_auth_core::consent::NewVersion {
            label: stored.label.clone(),
            in_force_from: stored.in_force_from,
            accept_again: stored.accept_again,
            lasts_days: stored.lasts_days,
            texts: stored.texts.clone(),
        };
        change(&mut new);
        document.publish(new)
    };
    assert!(again(|_| {}).is_ok());
    for change in [
        (|new| new.in_force_from = at(1)) as fn(&mut oxi_auth_core::consent::NewVersion),
        |new| new.accept_again = false,
        |new| new.lasts_days = Some(1),
        |new| new.texts = vec![text(0, 1, 0, true)],
        |new| new.texts.push(text(0, 1, 1, false)),
        |new| new.texts.clear(),
    ] {
        assert!(matches!(again(change), Err(PublishError::LabelTaken(_))));
    }
    let twice = again(|new| {
        new.label = VersionLabel::new("2").unwrap();
        new.texts.push(new.texts[0].clone());
    });
    assert_eq!(twice, Err(PublishError::Texts));

    let mut second = stored.clone();
    second.number = 3;
    second.label = VersionLabel::new("2").unwrap();
    let gap = Document::load(key(0), vec![stored, second]);
    assert_eq!(gap, Err(PublishError::BrokenDocument));
}

#[test]
fn a_pending_consent_has_a_secret_and_a_term() {
    let [one, two] = [PendingSecret::generate(), PendingSecret::generate()];
    assert_ne!(one.key(), two.key());
    assert!(!one.key().as_str().contains(one.expose()));
    assert!(!format!("{one:?}").contains(one.expose()));
    let read = PendingSecret::parse(one.expose()).unwrap();
    assert_eq!(read.key(), one.key());
    for bad in ["", "AAAA", &format!("{}A", one.expose())] {
        assert!(PendingSecret::parse(bad).is_err());
    }
    let begin = |waits| Pending::begin(one.key(), at(0), waits);
    assert!(begin(Duration::days(MAX_PENDING_DAYS)).is_ok());
    for waits in [
        Duration::zero(),
        Duration::hours(-1),
        Duration::days(MAX_PENDING_DAYS + 1),
    ] {
        assert_eq!(begin(waits), Err(Refusal::PendingTerm));
    }
    let pending = begin(Duration::hours(1)).unwrap();
    assert!(!pending.is_over(at(1) - Duration::seconds(1)) && pending.is_over(at(1)));
}

#[test]
fn a_stranger_cannot_fill_the_table() {
    let (_, _, store) = rows();
    let document = store.document(0);
    let secret = PendingSecret::generate();
    let mut pending = Pending::begin(secret.key(), at(0), Duration::hours(1)).unwrap();
    let asked = || Acceptance {
        request: Uuid::new_v4(),
        version: 1,
        language: Language::new("kk").unwrap(),
        method: Code::new("checkbox_web").unwrap(),
        speaker: Speaker::Person,
    };
    for _ in 0..MAX_PENDING_ENTRIES {
        let Ok(PendingAcceptance::New(entry)) = pending.accept(&secret, &document, &asked(), at(0))
        else {
            panic!("there is place");
        };
        pending.entries.push(entry);
    }
    let more = pending.accept(&secret, &document, &asked(), at(0));
    assert_eq!(more, Err(Refusal::TooManyPending));
}
