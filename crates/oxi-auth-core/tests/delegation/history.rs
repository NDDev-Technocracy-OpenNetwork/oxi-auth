//! Random histories: every decision and everything it leaves behind against the oracle.

use std::collections::{BTreeMap, BTreeSet};

use oxi_auth_core::delegation::{AcceptedState, Event, EventKind};
use rand::seq::SliceRandom;
use uuid::Uuid;

use super::commands::{Command, SUBJECTS};
use super::numbered::{all_met, run, setting};
use super::oracle::Log;
use super::store::{Store, accepted, uuid};
use super::writer::{name, random_history};

/// Runs the history on both sides. Returns the words that were met or the first difference.
fn play(history: &[Command]) -> Result<Vec<String>, String> {
    let (mut store, mut log) = (Store::default(), Log::default());
    let mut met = vec![];
    for command in history {
        let expected = log.expect(command);
        let told = store.carry_out(command);
        if told != expected {
            return Err(format!("{command:?}\nanswer {told}, oracle {expected}"));
        }
        same_rows(&store, &log).map_err(|why| format!("after {command:?}\n{why}"))?;
        met.push(format!("{}: {told}", name(command)));
    }
    same_events(&store, &log)?;
    Ok(met)
}

fn same_rows(store: &Store, log: &Log) -> Result<(), String> {
    for subject in 0..SUBJECTS.len() {
        let (row, fates, chain) = (
            store.subject(subject),
            log.fates(subject),
            log.chain(subject),
        );
        let working = fates.last().filter(|fate| fate.ended.is_none());
        let active = row.active().map(|active| active.id);
        if active != working.map(|fate| uuid(fate.request.id))
            || row.last_generation() != fates.len() as i64
        {
            return Err(format!("subject {subject}: {row:?}\noracle {fates:?}"));
        }
        for fate in &fates {
            let mut rows = store.delegations.iter();
            let kept = rows
                .find(|row| row.id == uuid(fate.request.id))
                .expect("a row");
            let reason = kept.ended.map(|ended| tag(&ended.reason, "reason"));
            if kept.generation != fate.generation
                || reason.as_deref() != fate.ended
                || kept.starts_from != fate.starts_from.map(accepted)
            {
                return Err(format!("{kept:?}\noracle {fate:?}"));
            }
        }
        // Every receipt stands on the one before it, and no number is skipped.
        let receipts = store.chain(subject);
        let mut before: Option<AcceptedState> = None;
        for (number, (receipt, done)) in (1..).zip(receipts.iter().zip(&chain)) {
            let here = accepted((number, done.result));
            if receipt.parent != before || receipt.accepted() != here {
                return Err(format!("{receipt:?}\noracle {number}: {done:?}"));
            }
            before = Some(here);
        }
        if receipts.len() != chain.len() || row.accepted() != before {
            return Err(format!("chain {receipts:?}\noracle {chain:?}"));
        }
    }
    Ok(())
}

fn tag(value: &impl serde::Serialize, name: &str) -> String {
    let value = serde_json::to_value(value).expect("a value");
    value[name].as_str().expect("a tag").to_owned()
}

/// Events must tell exactly what became of every delegation, once each.
fn same_events(store: &Store, log: &Log) -> Result<(), String> {
    let mut expected: BTreeMap<(Uuid, bool), String> = BTreeMap::new();
    for fate in (0..SUBJECTS.len()).flat_map(|subject| log.fates(subject)) {
        let id = uuid(fate.request.id);
        let start = format!("issued {:?}", fate.starts_from.map(accepted));
        expected.insert((id, true), start);
        if let Some(reason) = fate.ended {
            expected.insert((id, false), reason.to_owned());
        }
    }
    let mut told = BTreeMap::new();
    let mut disabled = 0;
    let ids: BTreeSet<Uuid> = store.events.iter().map(|event| event.id).collect();
    for event in &store.events {
        let (key, what) = match &event.what {
            EventKind::DelegationIssued {
                delegation,
                starts_from,
                ..
            } => ((*delegation, true), format!("issued {starts_from:?}")),
            EventKind::DelegationReplaced { delegation, .. } => {
                ((*delegation, false), "replaced".to_owned())
            }
            EventKind::DelegationRevoked {
                delegation, reason, ..
            } => ((*delegation, false), tag(reason, "reason")),
            EventKind::AgentDisabled { .. } => {
                disabled += 1;
                continue;
            }
        };
        told.insert(key, what);
    }
    let all = expected.len() + log.agents_disabled();
    if told != expected || disabled != log.agents_disabled() || ids.len() != all {
        return Err(format!("events {:?}\noracle {expected:?}", store.events));
    }
    Ok(())
}

/// A project that gets events twice and in any order, and asks nothing else.
fn working_by_events(events: &[Event]) -> BTreeSet<Uuid> {
    let mut last: BTreeMap<String, (i64, Uuid)> = BTreeMap::new();
    let mut ended = BTreeSet::new();
    for event in events {
        match &event.what {
            EventKind::DelegationIssued {
                subject,
                delegation,
                generation,
                ..
            } => {
                let known = last
                    .entry(format!("{subject:?}"))
                    .or_insert((0, *delegation));
                *known = (*known).max((*generation, *delegation));
            }
            EventKind::DelegationReplaced { delegation, .. }
            | EventKind::DelegationRevoked { delegation, .. } => {
                ended.insert(*delegation);
            }
            EventKind::AgentDisabled { .. } => {}
        }
    }
    let ids: BTreeSet<Uuid> = last.values().map(|(_, delegation)| *delegation).collect();
    &ids - &ended
}

/// Drops commands one at a time while the difference stays.
fn shrink(mut history: Vec<Command>) -> Vec<Command> {
    let mut at = 0;
    while at < history.len() {
        let mut shorter = history.clone();
        shorter.remove(at);
        if play(&shorter).is_err() {
            history = shorter;
            at = 0;
        } else {
            at += 1;
        }
    }
    history
}

#[test]
fn random_histories_agree_with_the_oracle() {
    let count = setting("DELEGATION_HISTORIES").unwrap_or(2_000);
    let met = run("histories", "DELEGATION_SEED", count, |rng| {
        let history = random_history(rng);
        play(&history).map_err(|_| {
            let short = shrink(history);
            let why = play(&short).expect_err("still wrong");
            let lines: String = short
                .iter()
                .map(|command| format!("  {command:?}\n"))
                .collect();
            format!("{why}\nthe whole history:\n{lines}")
        })
    });
    let kinds = [
        "issue: issued",
        "issue: issue repeated",
        "issue: access_denied",
        "issue: delegation_id_taken",
        "issue: agent_unavailable",
        "issue: nothing_delegated",
        "issue: unknown_permissions",
        "issue: confirmation_required",
        "issue: term_in_past",
        "revoke: revoked",
        "revoke: already ended",
        "revoke: delegation_not_found",
        "revoke: not_for_agents",
        "revoke: access_denied",
        "submit: accepted",
        "submit: result repeated",
        "submit: command_taken",
        "submit: stale_parent",
        "submit: access_denied",
        "submit: delegation_ended",
        "submit: delegation_expired",
        "submit: other_agent",
        "act: may act",
        "act: access_denied",
        "act: delegation_ended",
        "act: delegation_expired",
        "catch up: caught up",
        "catch up: more to read",
        "catch up: chain_differs",
        "catch up: not_for_agents",
    ];
    if count >= 2_000 {
        all_met(&met, &kinds);
    }
}

#[test]
fn events_twice_and_in_any_order_tell_who_works() {
    run("event orders", "DELEGATION_SEED", 200, |rng| {
        let mut store = Store::default();
        let mut log = Log::default();
        for command in random_history(rng) {
            log.expect(&command);
            store.carry_out(&command);
        }
        let mut events = [store.events.clone(), store.events.clone()].concat();
        events.shuffle(rng);
        let fates = (0..SUBJECTS.len()).filter_map(|subject| log.fates(subject).pop());
        let working: BTreeSet<Uuid> = fates
            .filter(|fate| fate.ended.is_none())
            .map(|fate| uuid(fate.request.id))
            .collect();
        let heard = working_by_events(&events);
        if heard == working {
            Ok(vec![])
        } else {
            Err(format!("heard {heard:?}\noracle {working:?}\n{events:?}"))
        }
    });
}
