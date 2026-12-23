//! After an erasure nothing leads from the ledger to the person.

use oxi_auth_core::consent::{DossierId, links_to_delete};
use uuid::Uuid;

use super::commands::PEOPLE;
use super::history::{people, random_history};
use super::numbered::run;
use super::store::Store;

/// Everything that is left of the module's tables, as text.
fn left(store: &Store) -> String {
    let entries = serde_json::to_string(&store.entries).unwrap();
    let pending: Vec<_> = store
        .pending
        .iter()
        .map(|(key, _, rows)| (key, rows))
        .collect();
    let links: Vec<_> = store
        .links
        .iter()
        .map(|link| (link.person, link.dossier))
        .collect();
    format!(
        "{entries} {} {}",
        serde_json::to_string(&pending).unwrap(),
        serde_json::to_string(&links).unwrap()
    )
}

/// The strongest form of "cannot be found": the rows of two worlds, where the same things happened
/// to people with other numbers, are the same rows. So no number, digest or keyed digest of a
/// person can be in them, whatever secret is known.
#[test]
fn the_rows_left_do_not_depend_on_who_the_people_were() {
    let others: Vec<Uuid> = (0..PEOPLE).map(|_| Uuid::now_v7()).collect();
    run("erasures", "CONSENT_SEED", 300, |rng| {
        let history = random_history(rng);
        let [first, second] = [people(), others.clone()].map(|numbers| {
            let mut store = Store::with(numbers.clone());
            for command in &history {
                store.carry_out(command);
            }
            let before = store.entries.clone();
            let erased = links_to_delete(&store.links, &numbers);
            store.links.retain(|link| !erased.contains(link));
            assert_eq!(store.entries, before, "a consent has changed");
            store
        });
        if left(&first) == left(&second) {
            Ok(vec![])
        } else {
            Err(format!("{}\n\n{}", left(&first), left(&second)))
        }
    });
}

#[test]
fn an_erasure_takes_the_joined_records_and_leaves_the_others() {
    run("erasures of one", "CONSENT_SEED", 300, |rng| {
        let mut store = Store::with(people());
        for command in random_history(rng) {
            store.carry_out(&command);
        }
        let gone: Vec<Uuid> = store
            .one_with(0)
            .into_iter()
            .map(|n| store.number_of(n))
            .collect();
        let before = store.links.clone();
        let erased = links_to_delete(&store.links, &gone);
        store.links.retain(|link| !erased.contains(link));
        for link in &before {
            let stays = store.links.contains(link);
            if stays == gone.contains(&link.person) {
                return Err(format!("{link:?} stays: {stays}, erased {gone:?}"));
            }
        }
        Ok(vec![])
    });
}

#[test]
fn a_dossier_number_tells_nothing_and_is_not_printed() {
    let [one, two] = [DossierId::generate(), DossierId::generate()];
    assert_ne!(one, two);
    assert_eq!(one.as_uuid().get_version_num(), 4);
    assert!(!format!("{one:?}").contains(&one.as_uuid().to_string()));
}
