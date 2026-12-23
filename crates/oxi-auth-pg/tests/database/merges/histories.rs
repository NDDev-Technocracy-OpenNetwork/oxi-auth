//! Random histories in the tables: after every step the rows are those of the oracle.
//!
//! To repeat a failed one: `MERGE_SEED=<number> MERGE_CASES=1`.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use oxi_auth_core::merge::{
    AllowMerges, DynMergePolicy, Fingerprint, FreshProof, Merge, MergeError, Separation, SignIn,
};
use oxi_auth_core::ports::{Actor, MergeAgreement, MergeAsker, MergeOrder};
use oxi_auth_core::rights::{Confirmation, PermissionCatalog};
use oxi_auth_core::{AuthError, AuthResult};
use serde::Serialize;
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::deal::By;
use super::life::{Act, Life, Met, code, steps};
use super::scene::{Scene, news, own_id, read_own};
use super::world::{Id, Rows, specs, uuid};
use crate::PgAuthStore;
use crate::database_tests::support::{Database, PROJECT_APP, Target};
use crate::store::merges::{find_merge, merge_at, plan_merge, plan_separation, separate_at};

impl Scene<'_> {
    fn asker(&self, by: &By, people: &[Id]) -> MergeAsker {
        let keep = match by {
            By::Themself { keep } => keep,
            By::Operator(key) => return MergeAsker::Operator { key: uuid(*key) },
            By::Admin(admin) => {
                return MergeAsker::Administrator {
                    actor: Actor {
                        person_id: uuid(*admin),
                        confirmation: Confirmation::Fresh,
                        session: None,
                    },
                    second_factor: true,
                };
            }
        };
        let proof = |person: &Id| {
            let entrances = self.rows.entrances.iter();
            FreshProof {
                record: uuid(*person),
                strength: self.rows.people[person].sign_in.strength(),
                entrances: entrances
                    .filter(|(_, row)| row.owner == *person)
                    .map(|(id, _)| uuid(*id))
                    .collect(),
            }
        };
        MergeAsker::Themself {
            proofs: people.iter().map(proof).collect(),
            keep_entrances: keep.iter().copied().map(uuid).collect(),
        }
    }

    async fn merge(
        &mut self,
        (kept, gone, by): (Id, Id, &By),
        at: DateTime<Utc>,
    ) -> Result<Merge, String> {
        let order = MergeOrder {
            kept: uuid(kept),
            gone: uuid(gone),
            by: self.asker(by, &[kept, gone]),
        };
        let db = self.store.db();
        let mut tx = db.identity_in(self.project).await.unwrap();
        let plan = plan_merge(&mut tx, &order, Some(at)).await;
        let plan = refusal(tx.finish(plan).await);
        let agreement = MergeAgreement {
            shown: plan
                .as_ref()
                .map_or_else(|_| no_plan(), |plan| plan.fingerprint().clone()),
            consents: vec![],
            undo_for: chrono::Duration::days(30),
        };
        let rule = DynMergePolicy::new_box(AllowMerges);
        let mut tx = db.identity_in(self.project).await.unwrap();
        let merged = merge_at(&mut tx, &order, &agreement, &rule, Some(at)).await;
        let merged = refusal(tx.finish(merged).await);
        assert_eq!(plan.err(), merged.as_ref().err().cloned());
        merged
    }

    async fn separate(
        &mut self,
        (number, by): (usize, &By),
        at: DateTime<Utc>,
    ) -> Result<Separation, String> {
        let id = self.merges[number];
        let db = self.store.db();
        let mut tx = db.identity_in(self.project).await.unwrap();
        let record = find_merge(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        let by = self.asker(by, &[record.kept.as_u128()]);
        let mut tx = db.identity_in(self.project).await.unwrap();
        let plan = plan_separation(&mut tx, &record, &by, Some(at)).await;
        let plan = refusal(tx.finish(plan).await);
        let shown = plan
            .as_ref()
            .map_or_else(|_| no_plan(), |plan| plan.fingerprint().clone());
        let mut tx = db.identity_in(self.project).await.unwrap();
        let separated = separate_at(&mut tx, id, &by, &shown, Some(at)).await;
        let separated = refusal(tx.finish(separated).await);
        assert_eq!(plan.err(), separated.as_ref().err().cloned());
        separated
    }

    /// The value with the numbers of the history, and every list in one order: lists are sorted by
    /// number, and copies have others in the table.
    fn plain(&self, value: &impl Serialize) -> Value {
        let mut text = serde_json::to_string(value).unwrap();
        for (id, copy) in &self.copies {
            text = text.replace(&copy.to_string(), &uuid(*id).to_string());
        }
        let mut value = serde_json::from_str(&text).unwrap();
        sort_lists(&mut value);
        value
    }

    /// Copies get numbers of their own in the table. Which is which is told by what stands there.
    async fn recognize_copies(&mut self, new: &Rows) {
        let known: BTreeSet<Uuid> = self
            .rows
            .own
            .keys()
            .map(|id| own_id(&self.copies, *id))
            .collect();
        let mut tx = self.store.db().identity_in(self.project).await.unwrap();
        let mut unknown = read_own(tx.conn()).await;
        tx.commit().await.unwrap();
        unknown.retain(|(id, _)| !known.contains(id));
        for (id, row) in news(&self.rows.own, &new.own) {
            if self.rows.own.contains_key(&id) {
                continue;
            }
            let found = unknown.iter().position(|(_, copy)| copy == row);
            let found = found.unwrap_or_else(|| panic!("no copy {row:?} in {unknown:?}"));
            self.copies.insert(id, unknown.swap_remove(found).0);
        }
        assert!(unknown.is_empty(), "copies nobody asked for: {unknown:?}");
    }
}

fn sort_lists(value: &mut Value) {
    match value {
        Value::Array(items) => {
            items.iter_mut().for_each(sort_lists);
            items.sort_by_key(Value::to_string);
        }
        Value::Object(fields) => fields.values_mut().for_each(sort_lists),
        _ => {}
    }
}

/// How a record is entered is found out by the tables, nothing stores it.
fn without_sign_in(mut rows: Rows) -> Rows {
    for person in rows.people.values_mut() {
        person.sign_in = SignIn::default();
    }
    rows
}

/// A plan that is refused has no fingerprint, and the merge is refused before it looks at one.
fn no_plan() -> Fingerprint {
    serde_json::from_str("\"nothing was shown\"").unwrap()
}

fn refusal<T>(result: AuthResult<T>) -> Result<T, String> {
    match result {
        Ok(done) => Ok(done),
        Err(AuthError::NotMerged(error)) => match *error {
            MergeError::Refused(refusal) => Err(code(refusal.for_journal())),
            other => panic!("{other:?}"),
        },
        Err(other) => panic!("{other:?}"),
    }
}

/// Play one history. Returns what was met in it.
async fn play(store: &PgAuthStore, project: &mut Transaction<'static, Postgres>, seed: u64) -> Met {
    let mut life = Life::stored();
    steps(seed).into_iter().for_each(|step| life.step(step));
    let mut scene = Scene::set(store, project).await;
    for (number, told) in life.told.take().unwrap().into_iter().enumerate() {
        let place = format!(
            "MERGE_SEED={seed} MERGE_CASES=1, step {number}: {:?}\n{}",
            told.act,
            life.story.join("\n")
        );
        match &told.act {
            Act::Change => {
                scene.write(&told.rows).await;
                scene.write_factors(&told.factors).await;
            }
            Act::Merge {
                kept,
                gone,
                by,
                done,
            } => {
                let merged = scene.merge((*kept, *gone, by), told.at).await;
                match (merged, done) {
                    (Ok(merged), Ok(expected)) => {
                        let plain = |merge: &Merge| {
                            let record = &merge.record;
                            let absorbed = &record.absorbed;
                            scene.plain(&(&record.changes, &record.shared, absorbed, &merge.closes))
                        };
                        assert_eq!(plain(&merged), plain(expected), "{place}");
                        scene.merges.push(merged.record.id);
                    }
                    (Err(refused), Err(expected)) => assert_eq!(refused, *expected, "{place}"),
                    (merged, _) => panic!("{merged:?} {place}"),
                }
            }
            Act::Undo { number, by, done } => {
                let separated = scene.separate((*number, by), told.at).await;
                match (separated, done) {
                    (Ok(separated), Ok(expected)) => {
                        let plain = |done: &Separation| {
                            scene.plain(&(&done.changes, &done.revokes, &done.closes))
                        };
                        assert_eq!(plain(&separated), plain(expected), "{place}");
                        assert_eq!(separated.copies.len(), expected.copies.len(), "{place}");
                        scene.recognize_copies(&told.rows).await;
                    }
                    (Err(refused), Err(expected)) => assert_eq!(refused, *expected, "{place}"),
                    (separated, _) => panic!("{separated:?} {place}"),
                }
            }
        }
        assert_eq!(
            without_sign_in(scene.read().await),
            without_sign_in(told.rows.clone()),
            "{place}"
        );
        scene.rows = told.rows;
    }
    life.met
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// A database for every worker: all histories use the same numbers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_histories_in_the_tables_agree_with_the_oracle() {
    const WORKERS: u64 = 4;
    let first = setting("MERGE_SEED").unwrap_or_else(|| u64::from(rand::random::<u32>()));
    let count = setting("MERGE_CASES").unwrap_or(100);
    let workers: Vec<_> = (0..WORKERS)
        .map(|worker| {
            tokio::spawn(async move {
                let mut target = Target::reader();
                target.catalog = Arc::new(PermissionCatalog::of_project(specs(), vec![]).unwrap());
                let database = Database::with(&target).await;
                let pool = database.pool(PROJECT_APP, 1).await;
                let store = database.connect_shared(&target, &pool).await;
                let mut met = Met::new();
                for seed in (first + worker..first + count).step_by(WORKERS as usize) {
                    let mut project = pool.begin().await.unwrap();
                    for (kind, times) in play(&store, &mut project, seed).await {
                        *met.entry(kind).or_default() += times;
                    }
                    project.rollback().await.unwrap();
                }
                met
            })
        })
        .collect();
    let mut met = Met::new();
    for worker in workers {
        for (kind, times) in worker.await.unwrap() {
            *met.entry(kind).or_default() += times;
        }
    }
    println!("{count} histories from {first}: {met:?}");
    if count < 100 {
        return;
    }
    // The rare answers are met in the longer runs of `oxi-auth-core`.
    for kind in [
        "merged",
        "merge refused: administrator_needed",
        "merge refused: outside_administration",
        "undone",
        "undone, some rows stay",
        "undone, a deny is copied",
        "undo refused: administrator_needed",
        "undo refused: already_undone",
    ] {
        assert!(met.contains_key(kind), "no {kind}: {met:?}");
    }
}
