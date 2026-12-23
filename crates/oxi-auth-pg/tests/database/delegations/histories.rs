//! Random histories through the real commands.
//!
//! To repeat a failed one:
//! `DELEGATION_SEED=<number> DELEGATION_DB_HISTORIES=1 cargo test -p oxi-auth-pg --lib histories`.

use std::sync::Arc;

use sqlx::{AssertSqlSafe, PgPool};
use tokio::runtime::Handle;

use super::commands::{Claim, Command, SUBJECTS, Spoil, root_of};
use super::numbered::{all_met, run, setting};
use super::oracle::Log;
use super::site::{Ground, Site};
use super::writer::{name, random_history};

/// Leave out what cannot be asked through the tables.
fn askable(history: Vec<Command>) -> Vec<Command> {
    let mut kept: Vec<Command> = vec![];
    for command in history {
        match command {
            // Only people take work back with a permission, see the catalog of the module.
            Command::Revoke {
                by: Claim::Service, ..
            } => {}
            // A row that is lost on the way belongs to the bare decision.
            Command::CatchUp {
                subject,
                who,
                applied,
                limit,
                spoil: Spoil::FirstRow,
            } => kept.push(Command::CatchUp {
                subject,
                who,
                applied,
                limit,
                spoil: Spoil::Nothing,
            }),
            // The id of an order of another organization is not seen from here. `tables` has it.
            Command::Issue(ref request)
                if kept.iter().any(|known| match known {
                    Command::Issue(known) => {
                        known.id == request.id && root_of(known.subject) != root_of(request.subject)
                    }
                    _ => false,
                }) => {}
            other => kept.push(other),
        }
    }
    kept
}

async fn play(ground: &Ground, history: &[Command]) -> Result<Vec<String>, String> {
    let (mut site, mut log) = (ground.site().await, Log::default());
    let mut met = vec![];
    for command in history {
        let states: Vec<u8> = match command {
            Command::CatchUp { subject, .. } => {
                let chain = log.chain(*subject);
                chain.iter().map(|done| done.result).collect()
            }
            _ => vec![],
        };
        let expected = log.expect(command);
        let told = site.carry_out(command, &states).await;
        if told != expected {
            return Err(format!("{command:?}\nanswer {told}, oracle {expected}"));
        }
        met.push(format!("{}: {told}", name(command)));
    }
    same_rows(&site, &log).await?;
    Ok(met)
}

async fn lines(superuser: &PgPool, sql: String) -> Vec<String> {
    let lines = sqlx::query_scalar(AssertSqlSafe(sql)).fetch_all(superuser);
    lines.await.unwrap()
}

fn same(what: &str, stored: &[String], expected: &[String]) -> Result<(), String> {
    if stored == expected {
        return Ok(());
    }
    Err(format!("{what}\nstored {stored:#?}\noracle {expected:#?}"))
}

fn state((number, byte): (i64, u8)) -> String {
    format!("{number}:{byte}")
}

/// Everything the tables say about the site against everything the oracle says.
async fn same_rows(site: &Site<'_>, log: &Log) -> Result<(), String> {
    let superuser = &site.ground.superuser;
    let mut told = vec![];
    for (subject, (place, kind, key)) in SUBJECTS.iter().enumerate() {
        let (fates, chain) = (log.fates(subject), log.chain(subject));
        let here = format!(
            "s.place_id = '{}' AND s.kind = '{kind}' AND s.key = '{key}'",
            site.id(*place)
        );
        let none = || "none".to_owned();
        let working = fates.last().filter(|fate| fate.ended.is_none());
        let last = chain.last().map(|done| (chain.len() as i64, done.result));
        let head = format!(
            "{} {} {}",
            fates.len(),
            working.map_or_else(none, |fate| site.id(fate.request.id).to_string()),
            last.map_or_else(none, state)
        );
        let stored = lines(
            superuser,
            format!(
                "SELECT concat_ws(' ', last_generation, coalesce(active_delegation_id::text, 'none'),
                        coalesce(accepted_number || ':' || get_byte(accepted_state, 0), 'none'))
                 FROM auth_reader.delegation_subject s WHERE {here}"
            ),
        )
        .await;
        // A subject that only refusals were about has no row.
        if !(stored.is_empty() && fates.is_empty() && chain.is_empty()) {
            same("head", &stored, &[head])?;
        }
        let expected: Vec<String> = fates
            .iter()
            .map(|fate| {
                format!(
                    "{} {} {} {}",
                    fate.generation,
                    site.id(fate.request.id),
                    fate.ended.unwrap_or("none"),
                    fate.starts_from.map_or_else(none, state)
                )
            })
            .collect();
        let stored = lines(
            superuser,
            format!(
                "SELECT concat_ws(' ', d.generation, d.id, coalesce(e.reason, 'none'),
                        coalesce(d.starts_number || ':' || get_byte(d.starts_state, 0), 'none'))
                 FROM auth_reader.delegation_subject s
                 JOIN auth_reader.delegation d ON d.subject_id = s.id
                 LEFT JOIN auth_reader.delegation_end e ON e.delegation_id = d.id
                 WHERE {here} ORDER BY d.generation"
            ),
        )
        .await;
        same("delegations", &stored, &expected)?;
        let expected: Vec<String> = (1..)
            .zip(&chain)
            .map(|(number, done)| format!("{number} {} {}", done.command, done.result))
            .collect();
        let stored = lines(
            superuser,
            format!(
                "SELECT concat_ws(' ', r.number, get_byte(r.command, 0), get_byte(r.result, 0))
                 FROM auth_reader.delegation_subject s
                 JOIN auth_reader.subject_receipt r ON r.subject_id = s.id
                 WHERE {here} ORDER BY r.number"
            ),
        )
        .await;
        same("receipts", &stored, &expected)?;
        for fate in &fates {
            let id = site.id(fate.request.id);
            told.push(format!("delegation_issued {id}"));
            match fate.ended {
                Some("replaced") => told.push(format!("delegation_replaced {id}")),
                Some(reason) => told.push(format!("delegation_revoked {id} {reason}")),
                None => {}
            }
        }
    }
    told.sort_unstable();
    let events = |only: &str| {
        format!(
            "SELECT concat_ws(' ', event, body->>'delegation', body->>'reason')
             FROM auth_reader.event_outbox
             WHERE tenant_id IN ('{}', '{}') AND event {only} 'agent_disabled'",
            site.id(1),
            site.id(2)
        )
    };
    let mut stored = lines(superuser, events("<>")).await;
    stored.sort_unstable();
    same("events", &stored, &told)?;
    let disabled = lines(superuser, events("=")).await.len();
    if disabled != log.agents_disabled() {
        return Err(format!("{disabled} events about disabled agents"));
    }
    Ok(())
}

/// Drops commands one at a time while the difference stays.
async fn shrink(ground: &Ground, mut history: Vec<Command>) -> Vec<Command> {
    let mut at = 0;
    while at < history.len() {
        let mut shorter = history.clone();
        shorter.remove(at);
        if play(ground, &shorter).await.is_err() {
            history = shorter;
        } else {
            at += 1;
        }
    }
    history
}

#[tokio::test(flavor = "multi_thread")]
async fn random_histories_in_the_database_agree_with_the_oracle() {
    let count = setting("DELEGATION_DB_HISTORIES").unwrap_or(150);
    let ground = Arc::new(Ground::start().await);
    let runtime = Handle::current();
    let met = tokio::task::spawn_blocking(move || {
        run("histories", "DELEGATION_SEED", count, |rng| {
            let history = askable(random_history(rng));
            runtime.block_on(async {
                let played = play(&ground, &history).await;
                if played.is_ok() {
                    return played;
                }
                let short = shrink(&ground, history).await;
                let why = play(&ground, &short).await.expect_err("still wrong");
                let lines: String = short.iter().map(|one| format!("  {one:?}\n")).collect();
                Err(format!("{why}\nthe whole history:\n{lines}"))
            })
        })
    });
    let met = met.await.unwrap();
    if count >= 150 {
        all_met(
            &met,
            &[
                "issue: issued",
                "issue: issue repeated",
                "issue: access_denied",
                "issue: agent_unavailable",
                "issue: confirmation_required",
                "revoke: revoked",
                "revoke: already ended",
                "revoke: delegation_not_found",
                "submit: accepted",
                "submit: result repeated",
                "submit: stale_parent",
                "submit: access_denied",
                "submit: delegation_ended",
                "act: may act",
                "act: access_denied",
                "act: delegation_ended",
                "catch up: caught up",
                "catch up: not_for_agents",
            ],
        );
    }
}
