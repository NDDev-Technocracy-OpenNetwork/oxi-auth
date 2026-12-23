//! Keeps one caller from filling the audit log with refusals.
//!
//! The first refusals of a minute are written as they are. The rest are only counted, and when the
//! minute is over one entry says how many there were. Nothing is hidden: who tried, and how often,
//! stays in the log.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use tokio::time::Instant;
use uuid::Uuid;

/// Refusals of one caller that are written one by one within [`WINDOW`].
const EACH: u32 = 20;
const WINDOW: Duration = Duration::from_secs(60);
/// Callers remembered at once. Beyond that refusals are written without a limit: the line behind
/// has one of its own.
const MOST: usize = 10_000;

/// Callers of this copy of the server. Every copy counts for itself.
#[derive(Debug, Default)]
pub(super) struct Brake {
    callers: HashMap<(Uuid, AuditActor), Minute>,
}

#[derive(Debug)]
struct Minute {
    since: Instant,
    written: u32,
    counted: i64,
    last: DateTime<Utc>,
}

impl Brake {
    /// Whether to write this refusal. The second value tells about an earlier minute.
    pub(super) fn admit(&mut self, entry: &AuditEntry, now: Instant) -> (bool, Option<AuditEntry>) {
        let caller = (entry.tenant_id, entry.actor);
        if !self.callers.contains_key(&caller) && self.callers.len() >= MOST {
            self.callers
                .retain(|_, minute| minute.counted > 0 || !minute.is_over(now));
            if self.callers.len() >= MOST {
                return (true, None);
            }
        }
        let minute = self.callers.entry(caller).or_insert(Minute {
            since: now,
            written: 0,
            counted: 0,
            last: entry.at(),
        });
        let mut before = None;
        if minute.is_over(now) {
            before = minute.summary(caller);
            *minute = Minute {
                since: now,
                written: 0,
                counted: 0,
                last: entry.at(),
            };
        }
        minute.last = entry.at();
        if minute.written < EACH {
            minute.written += 1;
            return (true, before);
        }
        minute.counted = minute.counted.saturating_add(1);
        (false, before)
    }

    /// What to tell about minutes that are over. They are forgotten.
    pub(super) fn over(&mut self, now: Instant) -> Vec<AuditEntry> {
        self.take(|minute| minute.is_over(now))
    }

    /// The server ends: tell about the minutes that are not over too.
    pub(super) fn all(&mut self) -> Vec<AuditEntry> {
        self.take(|_| true)
    }

    fn take(&mut self, which: impl Fn(&Minute) -> bool) -> Vec<AuditEntry> {
        self.callers
            .extract_if(|_, minute| which(minute))
            .filter_map(|(caller, minute)| minute.summary(caller))
            .collect()
    }
}

impl Minute {
    fn is_over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) >= WINDOW
    }

    fn summary(&self, (tenant_id, actor): (Uuid, AuditActor)) -> Option<AuditEntry> {
        if self.counted == 0 {
            return None;
        }
        let action = ActionCode::from(AuthAuditAction::RefusalsCounted);
        let entry = AuditEntry::new(tenant_id, action, AuditResult::Refused, actor, self.last);
        let count = AuditCode::try_from("count").ok()?;
        entry.with_detail(count, Detail::Number(self.counted)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(tenant: Uuid, person: Uuid) -> AuditEntry {
        let action = ActionCode::from(AuthAuditAction::AccessDenied);
        let actor = AuditActor::Person { person };
        AuditEntry::new(tenant, action, AuditResult::Refused, actor, Utc::now())
    }

    fn written(brake: &mut Brake, entry: &AuditEntry, times: u32, now: Instant) -> usize {
        (0..times).filter(|_| brake.admit(entry, now).0).count()
    }

    fn count(entry: &AuditEntry) -> i64 {
        assert_eq!(entry.action.as_str(), "auth.refusals_counted");
        entry.details_json()["count"].as_i64().unwrap()
    }

    #[test]
    fn a_minute_has_twenty_entries_and_then_a_number() {
        let (mut brake, start) = (Brake::default(), Instant::now());
        let (tenant, alice, bob) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let entry = refusal(tenant, alice);
        assert_eq!(written(&mut brake, &entry, 100, start), 20);
        // Somebody else, and the same person at another organization, are not affected.
        assert_eq!(written(&mut brake, &refusal(tenant, bob), 5, start), 5);
        let elsewhere = refusal(Uuid::now_v7(), alice);
        assert_eq!(written(&mut brake, &elsewhere, 5, start), 5);

        let almost = start + WINDOW - Duration::from_millis(1);
        assert!(brake.over(almost).is_empty());
        assert!(!brake.admit(&entry, almost).0);
        let told = brake.over(start + WINDOW);
        assert_eq!(told.len(), 1, "nothing to say about the others");
        assert_eq!(count(&told[0]), 81);
        assert_eq!((told[0].tenant_id, told[0].actor), (tenant, entry.actor));
        assert!(brake.over(start + WINDOW).is_empty(), "told once");
        assert!(brake.callers.is_empty(), "nobody is remembered for ever");
    }

    #[test]
    fn a_new_minute_tells_about_the_one_before() {
        let (mut brake, start) = (Brake::default(), Instant::now());
        let entry = refusal(Uuid::now_v7(), Uuid::now_v7());
        written(&mut brake, &entry, 23, start);
        let (admitted, before) = brake.admit(&entry, start + WINDOW);
        assert!(admitted);
        assert_eq!(count(&before.unwrap()), 3);
        assert_eq!(written(&mut brake, &entry, 100, start + WINDOW), 19);
        assert_eq!(count(&brake.all()[0]), 81);
    }

    #[test]
    fn a_crowd_does_not_take_the_memory() {
        let (mut brake, start) = (Brake::default(), Instant::now());
        let tenant = Uuid::now_v7();
        for _ in 0..MOST {
            assert!(brake.admit(&refusal(tenant, Uuid::now_v7()), start).0);
        }
        let late = refusal(tenant, Uuid::now_v7());
        assert_eq!(
            written(&mut brake, &late, 30, start),
            30,
            "no room, no limit"
        );
        assert_eq!(brake.callers.len(), MOST);
        assert!(brake.admit(&late, start + WINDOW).0);
        assert_eq!(
            brake.callers.len(),
            1,
            "room is made of minutes that are over"
        );
    }
}
