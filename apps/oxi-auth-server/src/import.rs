//! `import-people` (with `--dry-run` and `rollback`) and `finish-import`: universal port for
//! moving people, passwords, contacts, roles, and consents from any legacy system.
//!
//! Every report holds UUIDs, counts, and constant reason codes only: a name, address, or password
//! hash never gets there.

use std::collections::{BTreeSet, HashSet};

use chrono::Utc;
use clap::{Args, Subcommand};
use oxi_auth_core::contact::DefaultCountry;
use oxi_auth_core::import::{
    ImportAdapter, ImportAnswer, ImportBatchReport, ImportKey, ImportLine, ImportRefusal,
    ImportReportCounts, ImportResult, ImportedPerson, Note, Part, Rehearsal, RollbackOptions,
    SignInOutlook,
};
use oxi_auth_core::ports::ImportStore;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::config_file;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use uuid::Uuid;

/// No person is that long. A file without line breaks must not fill the memory.
const LONGEST_LINE: u64 = 1024 * 1024;

/// Default portion size chosen from the 200,000-person PostgreSQL 19 benchmark
/// (`database_tests::import_scale`): worst-case 100% rights-changing updates hold the
/// organization queue (`tx.change_rights()`) for ~488 ms (tx ~559 ms max even in debug builds),
/// keeping ~2x headroom under the 1-second queue budget while preserving near-peak bulk create
/// throughput (~128 ms/portion; at 500, queue hold exceeds 1.45 s).
pub const DEFAULT_PORTION: u16 = 200;

#[derive(Args, Debug)]
pub struct ImportArgs {
    /// Validate input, conflicts, already-imported records, and password policy without writing
    /// a single row to the database, and print the structured JSON report.
    #[arg(long, alias = "check")]
    pub dry_run: bool,

    /// How many people are written at once. Changes of rights in an organization wait while a
    /// portion with such changes is written.
    #[arg(long, default_value_t = DEFAULT_PORTION, value_parser = clap::value_parser!(u16).range(1..=2000))]
    pub portion: u16,

    /// Optional subcommand (for example `rollback`).
    #[command(subcommand)]
    pub command: Option<ImportCommand>,
}

#[derive(Subcommand, Debug)]
pub enum ImportCommand {
    /// Fail-closed rollback of one previously imported batch (`--batch-id`).
    Rollback(RollbackArgs),
}

#[derive(Args, Debug)]
pub struct RollbackArgs {
    /// Batch UUID returned by `import-people`.
    #[arg(long)]
    pub batch_id: Uuid,

    /// Inspect which people in the batch would be rolled back or skipped without writing to DB.
    #[arg(long)]
    pub dry_run: bool,

    /// Skip active or modified people instead of aborting the whole rollback when any person in
    /// the batch has already signed in or changed since import.
    #[arg(long)]
    pub skip_active: bool,
}

/// A person and the line they stand in.
struct Record {
    line: u64,
    person: ImportedPerson,
}

#[derive(Default)]
struct Report {
    lines: u64,
    counts: ImportReportCounts,
}

/// The name of a code as the report shows it, for an enum with or without fields.
fn name_of(value: &Value, tag: &str) -> String {
    let named = value.get(tag).unwrap_or(value);
    named.as_str().unwrap_or("unknown").to_owned()
}

impl Report {
    fn refuse(&mut self, line: u64, id: Option<Uuid>, refusal: &impl Serialize) {
        let refusal = json!(refusal);
        self.counts
            .record_refusal_code(name_of(&refusal, "refused"));
        let mut entry = json!({ "line": line, "id": id });
        if let (Value::Object(entry), Value::Object(refusal)) = (&mut entry, refusal) {
            entry.extend(refusal);
        }
        println!("{entry}");
    }

    fn answer(&mut self, record: &Record, answer: &ImportAnswer) {
        let (result, kept, left_out, outlook) = match answer {
            ImportAnswer::Refused(refusal) => {
                return self.refuse(record.line, Some(record.person.id), refusal);
            }
            ImportAnswer::Done {
                result,
                kept,
                left_out,
                outlook,
            } => (result, kept, left_out, outlook),
        };
        self.counts.record_answer(answer);
        let needs_attention = matches!(
            outlook,
            SignInOutlook::NeedsHelp | SignInOutlook::NoMembership
        );
        if !kept.is_empty() || !left_out.is_empty() || needs_attention {
            println!(
                "{}",
                json!({
                    "line": record.line,
                    "id": record.person.id,
                    "result": result,
                    "kept": kept,
                    "left_out": left_out,
                    "sign_in": outlook,
                })
            );
        }
    }

    fn summary(&self, batch_id: Option<Uuid>, dry_run: bool) -> ImportBatchReport {
        ImportBatchReport::new(batch_id, dry_run, self.lines, self.counts.clone())
    }
}

/// Where the portions go.
struct Import<'a> {
    store: &'a PgAuthStore,
    key: ImportKey,
    batch_id: Option<Uuid>,
    /// Set when nothing is written (`--dry-run`).
    rehearsal: Option<Rehearsal>,
}

impl Import<'_> {
    async fn send(&mut self, records: &[Record]) -> Result<Vec<ImportAnswer>, String> {
        let people: Vec<ImportedPerson> = records.iter().map(|r| r.person.clone()).collect();
        let now = Utc::now();
        match &mut self.rehearsal {
            Some(rehearsal) => {
                self.store
                    .rehearse_import(&self.key, &people, rehearsal, now)
                    .await
            }
            None => {
                let batch_id = self.batch_id.unwrap_or_else(Uuid::now_v7);
                self.store
                    .import_people_batch(batch_id, &self.key, &people, now)
                    .await
            }
        }
        .map_err(|e| {
            let line = records.first().map_or(0, |record| record.line);
            format!(
                "stopped at line {line}: {e}. Everything before it is done; start the command \
                 again with the same input"
            )
        })
    }
}

/// Another record of the same input may still make room: an address moves from one person to
/// another, or the record that stays after a merge comes later.
const fn may_still_work(refusal: &ImportRefusal) -> bool {
    matches!(
        refusal,
        ImportRefusal::AddressTaken { .. }
            | ImportRefusal::UnknownPerson { .. }
            | ImportRefusal::Busy
    )
}

fn address_of_another_count(left_out: &[Note]) -> usize {
    left_out
        .iter()
        .filter(|note| matches!(note, Note::AddressOfAnother { .. }))
        .count()
}

/// Carried across retries when a record was already written (or rehearsed) without a typed/former
/// address that belonged to somebody else at the time.
struct PriorDone {
    result: ImportResult,
    kept: BTreeSet<Part>,
    left_out: Vec<Note>,
}

struct Pending {
    record: Record,
    prior: Option<PriorDone>,
}

const fn merge_result(first: ImportResult, next: ImportResult) -> ImportResult {
    match (first, next) {
        (ImportResult::Created, _) | (_, ImportResult::Created) => ImportResult::Created,
        (ImportResult::Updated, _) | (_, ImportResult::Updated) => ImportResult::Updated,
        (ImportResult::Unchanged, ImportResult::Unchanged) => ImportResult::Unchanged,
    }
}

fn combine_answer(prior: Option<&PriorDone>, answer: ImportAnswer) -> ImportAnswer {
    match (prior, answer) {
        (
            Some(prev),
            ImportAnswer::Done {
                result,
                mut kept,
                left_out,
                outlook,
            },
        ) => {
            kept.extend(prev.kept.iter().copied());
            ImportAnswer::Done {
                result: merge_result(prev.result, result),
                kept,
                left_out,
                outlook,
            }
        }
        (_, other) => other,
    }
}

fn pending_score(items: &[Pending]) -> (usize, usize, usize) {
    let refused = items.iter().filter(|item| item.prior.is_none()).count();
    let notes = items
        .iter()
        .filter_map(|item| item.prior.as_ref())
        .map(|prior| address_of_another_count(&prior.left_out))
        .sum();
    (items.len(), refused, notes)
}

/// `import-people`: either roll back a previous batch (`import-people rollback --batch-id ...`) or
/// read canonical JSONL records from standard input to its end.
pub async fn import_people(
    store: &PgAuthStore,
    key: ImportKey,
    country: DefaultCountry,
    args: &ImportArgs,
) -> Result<(), String> {
    if let Some(ImportCommand::Rollback(rollback)) = &args.command {
        return rollback_import(store, key, rollback, args.dry_run).await;
    }

    let batch_id = (!args.dry_run).then(Uuid::now_v7);
    let mut import = Import {
        store,
        key,
        batch_id,
        rehearsal: args.dry_run.then(Rehearsal::default),
    };
    let mut report = Report::default();
    let mut input = BufReader::new(tokio::io::stdin());
    let (mut seen, mut portion, mut later) = (HashSet::new(), Vec::new(), Vec::new());
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let read = (&mut input)
            .take(LONGEST_LINE)
            .read_until(b'\n', &mut raw)
            .await
            .map_err(|e| format!("the input cannot be read: {e}"))?;
        if read > 0 {
            report.lines += 1;
            if u64::try_from(read).unwrap_or(LONGEST_LINE) == LONGEST_LINE {
                return Err(format!("line {} is too long", report.lines));
            }
            match read_line(&raw, country, &mut seen) {
                Ok(Some(person)) => portion.push(Record {
                    line: report.lines,
                    person,
                }),
                Ok(None) => {}
                Err((id, refusal)) => report.refuse(report.lines, id, &refusal),
            }
        }
        if portion.len() >= usize::from(args.portion) || (read == 0 && !portion.is_empty()) {
            let answers = import.send(&portion).await?;
            for (record, answer) in portion.drain(..).zip(answers) {
                match answer {
                    ImportAnswer::Refused(refusal) if may_still_work(&refusal) => {
                        later.push(Pending {
                            record,
                            prior: None,
                        });
                    }
                    ImportAnswer::Done {
                        result,
                        kept,
                        left_out,
                        outlook: _,
                    } if address_of_another_count(&left_out) > 0 => {
                        later.push(Pending {
                            record,
                            prior: Some(PriorDone {
                                result,
                                kept,
                                left_out,
                            }),
                        });
                    }
                    answer => report.answer(&record, &answer),
                }
            }
        }
        if read == 0 {
            break;
        }
    }
    try_again(&mut import, later, args.portion, &mut report).await?;
    let summary = report.summary(batch_id, args.dry_run);
    println!("{}", json!(summary));
    if summary.skipped == 0 {
        Ok(())
    } else {
        Err(format!(
            "refused: {} (conflicts: {}, errors: {}). The reasons are in the report",
            summary.skipped, summary.conflicts, summary.errors
        ))
    }
}

async fn rollback_import(
    store: &PgAuthStore,
    key: ImportKey,
    args: &RollbackArgs,
    parent_dry_run: bool,
) -> Result<(), String> {
    let options = RollbackOptions {
        dry_run: args.dry_run || parent_dry_run,
        skip_active: args.skip_active,
    };
    let report = store
        .rollback_import_batch(args.batch_id, &key, options, Utc::now())
        .await
        .map_err(|e| format!("the import batch cannot be rolled back: {e}"))?;
    println!("{}", json!(report));
    if report.aborted {
        Err(format!(
            "rollback aborted: {} people in batch {} are already active or modified \
             ({} eligible; re-run with --skip-active to roll back only untouched records)",
            report.skipped_active.len(),
            report.batch_id,
            report.eligible
        ))
    } else {
        Ok(())
    }
}

/// As long as one more of them gets through (including unproved/former addresses freed by later
/// records in the same input).
async fn try_again(
    import: &mut Import<'_>,
    mut later: Vec<Pending>,
    portion: u16,
    report: &mut Report,
) -> Result<(), String> {
    let chunk_size = usize::from(portion);
    while !later.is_empty() {
        let before = pending_score(&later);
        let mut next_later = Vec::new();
        let mut last_answers = Vec::new();
        let mut items = later.into_iter().peekable();
        while items.peek().is_some() {
            let batch: Vec<Pending> = items.by_ref().take(chunk_size).collect();
            let records: Vec<Record> = batch
                .iter()
                .map(|item| Record {
                    line: item.record.line,
                    person: item.record.person.clone(),
                })
                .collect();
            let answers = import.send(&records).await?;
            for (item, raw_answer) in batch.into_iter().zip(answers) {
                let answer = combine_answer(item.prior.as_ref(), raw_answer);
                match &answer {
                    ImportAnswer::Refused(refusal) if may_still_work(refusal) => {
                        next_later.push(Pending {
                            record: item.record,
                            prior: None,
                        });
                        last_answers.push(answer);
                    }
                    ImportAnswer::Done {
                        result,
                        kept,
                        left_out,
                        ..
                    } if address_of_another_count(left_out) > 0 => {
                        next_later.push(Pending {
                            record: item.record,
                            prior: Some(PriorDone {
                                result: *result,
                                kept: kept.clone(),
                                left_out: left_out.clone(),
                            }),
                        });
                        last_answers.push(answer);
                    }
                    _ => report.answer(&item.record, &answer),
                }
            }
        }
        if next_later.is_empty() {
            return Ok(());
        }
        if pending_score(&next_later) >= before {
            for (item, answer) in next_later.iter().zip(&last_answers) {
                report.answer(&item.record, answer);
            }
            return Ok(());
        }
        later = next_later;
    }
    Ok(())
}

/// `None` for an empty line.
fn read_line(
    raw: &[u8],
    country: DefaultCountry,
    seen: &mut HashSet<Uuid>,
) -> Result<Option<ImportedPerson>, (Option<Uuid>, Value)> {
    let unreadable = |place: String| (None, json!({ "refused": "unreadable", "place": place }));
    let text =
        std::str::from_utf8(raw).map_err(|_| unreadable("the line is not UTF-8".to_owned()))?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let line: ImportLine = config_file::parse(text).map_err(|(_, place)| unreadable(place))?;
    let id = line.person_id();
    if !seen.insert(id) {
        return Err((Some(id), json!({ "refused": "person_twice" })));
    }
    line.into_imported_person(country)
        .map(Some)
        .map_err(|refusal| (Some(id), json!(refusal)))
}

/// `finish-import`: forget what the imports wrote, and say how many old passwords are left.
pub async fn finish_import(store: &PgAuthStore) -> Result<(), String> {
    let finished = store
        .finish_import()
        .await
        .map_err(|e| format!("the import cannot be finished: {e}"))?;
    println!(
        "{}",
        json!({
            "forgotten": finished.forgotten,
            "imported_passwords_left": finished.imported_passwords,
        })
    );
    if finished.imported_passwords == 0 {
        Ok(())
    } else {
        Err(format!(
            "{} people have not signed in yet and still have a password of the older system. Keep \
             OXI_AUTH_IMPORTED_PASSWORDS on, or they can sign in with a code only",
            finished.imported_passwords
        ))
    }
}
