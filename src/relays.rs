//! Relay top-up: when too few configured relays accept our events, publish to relays from a
//! fixed backup list as well. Relays learned from other people are never used.
use nostr_sdk::{EventId, RelayUrl};
use std::collections::{HashMap, HashSet};

/// A relay that refused or missed this many sends in a row does not work.
pub const MAX_FAILS: u32 = 3;
/// A backup that stopped working is not tried again for this long.
pub const BACKUP_RETRY_SECS: u64 = 3600;
/// After a relay refused an event, catch-up sends to it stop for this long: it may be
/// limiting our rate. Each further refusal in a row doubles the pause, up to
/// `BACKFILL_MAX_PAUSE_SECS`; a catch-up it accepts ends the doubling.
pub const BACKFILL_PAUSE_SECS: u64 = 300;
/// The longest pause after refusals in a row. A relay that bans us for a while must not
/// be asked every few minutes.
pub const BACKFILL_MAX_PAUSE_SECS: u64 = 2 * 3600;
/// Catch-up sends per publish pass (one tick). Catching up is never urgent, and a burst of
/// old events from one address gets it rate-limited or banned, for the fresh events too.
pub const BACKFILL_PER_TICK: usize = 2;
/// A refused announcement is not offered to that relay again for this long. It may never
/// take it (e.g. too old), and must not hold up the next ones.
pub const BACKFILL_RETRY_SECS: u64 = 6 * 3600;

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Add(String),
    Remove(String),
}

pub struct TopUp {
    configured: Vec<String>,
    backups: Vec<String>,
    target: usize,
    fails: HashMap<RelayUrl, u32>,
    retry_at: HashMap<String, u64>,
    active: Vec<String>,
}

impl TopUp {
    /// `target` 0 turns top-up off.
    pub fn new(configured: &[String], backups: &[String], target: usize) -> Self {
        let mut seen: HashSet<RelayUrl> = configured
            .iter()
            .filter_map(|r| RelayUrl::parse(r).ok())
            .collect();
        Self {
            configured: configured.to_vec(),
            backups: backups
                .iter()
                .filter(|r| RelayUrl::parse(r).is_ok_and(|u| seen.insert(u)))
                .cloned()
                .collect(),
            target,
            fails: HashMap::new(),
            retry_at: HashMap::new(),
            active: Vec::new(),
        }
    }

    /// Record which relays accepted an event and which did not. Call it for oracle events
    /// only: a relay that takes other kinds but refuses these is of no use here.
    pub fn observe<'a>(
        &mut self,
        accepted: impl IntoIterator<Item = &'a RelayUrl>,
        failed: impl IntoIterator<Item = &'a RelayUrl>,
    ) {
        for u in accepted {
            self.fails.remove(u);
        }
        for u in failed {
            *self.fails.entry(u.clone()).or_default() += 1;
        }
    }

    /// A relay works until it has failed `MAX_FAILS` times in a row.
    pub fn works(&self, r: &str) -> bool {
        RelayUrl::parse(r).is_ok_and(|u| self.fails.get(&u).is_none_or(|n| *n < MAX_FAILS))
    }

    /// Relays to publish to now: the configured ones, always, and the active backups.
    pub fn current(&self) -> Vec<String> {
        self.configured
            .iter()
            .chain(&self.active)
            .cloned()
            .collect()
    }

    /// Drop active backups that stopped working, then activate the next backups in order until
    /// `target` relays work. Backups stay active when configured relays recover, so that a
    /// relay that comes and goes does not make the set flap.
    pub fn plan(&mut self, t: u64) -> Vec<Change> {
        let mut changes = Vec::new();
        if self.target == 0 {
            return changes;
        }
        let (keep, dropped): (Vec<_>, Vec<_>) = std::mem::take(&mut self.active)
            .into_iter()
            .partition(|r| self.works(r));
        self.active = keep;
        for r in dropped {
            self.retry_at.insert(r.clone(), t + BACKUP_RETRY_SECS);
            if let Ok(u) = RelayUrl::parse(&r) {
                self.fails.remove(&u);
            }
            changes.push(Change::Remove(r));
        }
        let mut working = self.current().iter().filter(|r| self.works(r)).count();
        for r in &self.backups {
            if working >= self.target {
                break;
            }
            if self.active.contains(r) || self.retry_at.get(r).is_some_and(|at| t < *at) {
                continue;
            }
            self.active.push(r.clone());
            working += 1;
            changes.push(Change::Add(r.clone()));
        }
        changes
    }
}

/// Which relays still lack an announcement, and when to offer it to them. The pauses are in
/// memory only; what was accepted is stored with the event.
#[derive(Default)]
pub struct Backfill {
    paused: HashMap<RelayUrl, u64>,
    refused: HashMap<(RelayUrl, EventId), u64>,
    /// Refusals in a row per relay, since it last accepted a catch-up.
    strikes: HashMap<RelayUrl, u32>,
}

impl Backfill {
    /// Of the `working` relays, those that have not accepted `event` and may be tried now.
    pub fn targets(
        &self,
        working: &[String],
        accepted: &[String],
        event: EventId,
        t: u64,
    ) -> Vec<RelayUrl> {
        let accepted: HashSet<RelayUrl> = accepted
            .iter()
            .filter_map(|r| RelayUrl::parse(r).ok())
            .collect();
        working
            .iter()
            .filter_map(|r| RelayUrl::parse(r).ok())
            .filter(|u| !accepted.contains(u))
            .filter(|u| self.paused.get(u).is_none_or(|at| *at <= t))
            .filter(|u| {
                self.refused
                    .get(&(u.clone(), event))
                    .is_none_or(|at| *at <= t)
            })
            .collect()
    }

    /// `relay` refused `event`: pause catch-up sends to it, and do not offer it `event`
    /// again for a long while.
    pub fn failed(&mut self, relay: &RelayUrl, event: EventId, t: u64) {
        self.refused.retain(|_, at| *at > t);
        self.pause(relay, t);
        self.refused
            .insert((relay.clone(), event), t + BACKFILL_RETRY_SECS);
    }

    /// `relay` refused something (any event): pause catch-up sends to it, longer for each
    /// refusal in a row.
    pub fn pause(&mut self, relay: &RelayUrl, t: u64) {
        let n = self.strikes.entry(relay.clone()).or_insert(0);
        *n = n.saturating_add(1);
        let secs = BACKFILL_PAUSE_SECS
            .saturating_mul(1u64 << (*n - 1).min(16))
            .min(BACKFILL_MAX_PAUSE_SECS);
        let until = t + secs;
        let at = self.paused.entry(relay.clone()).or_insert(0);
        *at = (*at).max(until);
    }

    /// These relays accepted a catch-up: they take our events again at this pace.
    pub fn accepted<'a>(&mut self, relays: impl IntoIterator<Item = &'a RelayUrl>) {
        for r in relays {
            self.strikes.remove(r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| format!("wss://{s}.example")).collect()
    }

    fn url(name: &str) -> RelayUrl {
        RelayUrl::parse(&l(&[name])[0]).unwrap()
    }

    fn fail(p: &mut TopUp, name: &str, n: u32) {
        for _ in 0..n {
            p.observe([], [&url(name)]);
        }
    }

    fn add(n: &str) -> Change {
        Change::Add(l(&[n])[0].clone())
    }

    fn remove(n: &str) -> Change {
        Change::Remove(l(&[n])[0].clone())
    }

    #[test]
    fn enough_working_relays_need_no_backup() {
        let mut p = TopUp::new(&l(&["a", "b"]), &l(&["x"]), 2);
        assert!(p.plan(0).is_empty());
        fail(&mut p, "a", MAX_FAILS - 1);
        assert!(p.plan(0).is_empty(), "a short outage is not a failure");
        p.observe([&url("a")], []);
        fail(&mut p, "a", MAX_FAILS - 1);
        assert!(p.plan(0).is_empty(), "failures must be in a row");
    }

    #[test]
    fn short_config_is_topped_up_in_order() {
        let mut p = TopUp::new(&l(&["a"]), &l(&["x", "y", "z"]), 3);
        assert_eq!(p.plan(0), [add("x"), add("y")]);
        assert_eq!(p.current(), l(&["a", "x", "y"]));
        assert!(p.plan(0).is_empty());
    }

    #[test]
    fn failing_configured_relay_is_kept_and_replaced_once() {
        let mut p = TopUp::new(&l(&["a", "b"]), &l(&["x", "y"]), 2);
        fail(&mut p, "a", MAX_FAILS);
        assert_eq!(p.plan(0), [add("x")]);
        assert_eq!(
            p.current(),
            l(&["a", "b", "x"]),
            "configured relays are always tried"
        );
        p.observe([&url("a")], []);
        assert!(p.plan(0).is_empty(), "no flapping when it recovers");
    }

    #[test]
    fn failing_backup_is_dropped_and_retried_later() {
        let mut p = TopUp::new(&l(&["a"]), &l(&["x", "y"]), 2);
        assert_eq!(p.plan(0), [add("x")]);
        fail(&mut p, "x", MAX_FAILS);
        assert_eq!(p.plan(10), [remove("x"), add("y")]);
        fail(&mut p, "y", MAX_FAILS);
        assert_eq!(p.plan(20), [remove("y")], "x is still waiting");
        assert_eq!(p.plan(10 + BACKUP_RETRY_SECS), [add("x")]);
    }

    #[test]
    fn duplicates_and_bad_urls_are_ignored() {
        let backups = [
            "wss://a.example/".to_string(),
            "nonsense".to_string(),
            "wss://x.example".to_string(),
        ];
        let mut p = TopUp::new(&l(&["a"]), &backups, 5);
        assert_eq!(p.plan(0), [add("x")]);
    }

    #[test]
    fn backfill_goes_only_to_relays_that_lack_the_event() {
        let b = Backfill::default();
        let ev = EventId::all_zeros();
        let accepted = [
            "wss://a.example/".to_string(),
            "wss://gone.example".to_string(),
        ];
        assert_eq!(b.targets(&l(&["a", "x"]), &accepted, ev, 0), [url("x")]);
        assert!(b.targets(&l(&["a"]), &accepted, ev, 0).is_empty());
    }

    #[test]
    fn refusal_pauses_the_relay_briefly_and_the_event_for_longer() {
        let mut b = Backfill::default();
        let (one, two) = (EventId::all_zeros(), EventId::from_byte_array([1; 32]));
        let both = l(&["a", "x"]);
        b.failed(&url("x"), one, 0);
        assert_eq!(
            b.targets(&both, &[], two, 1),
            [url("a")],
            "x is paused, a is not"
        );
        let t = BACKFILL_PAUSE_SECS;
        assert_eq!(
            b.targets(&both, &[], one, t),
            [url("a")],
            "x refused this one"
        );
        assert_eq!(
            b.targets(&both, &[], two, t),
            [url("a"), url("x")],
            "not held up by it"
        );
        assert_eq!(
            b.targets(&both, &[], one, BACKFILL_RETRY_SECS),
            [url("a"), url("x")]
        );
    }

    #[test]
    fn refusals_in_a_row_double_the_pause_up_to_the_cap() {
        let mut b = Backfill::default();
        let ev = EventId::all_zeros();
        let x = l(&["x"]);
        let mut t = 0;
        let mut pause = BACKFILL_PAUSE_SECS;
        for _ in 0..8 {
            b.pause(&url("x"), t);
            assert!(
                b.targets(&x, &[], ev, t + pause - 1).is_empty(),
                "paused {pause}"
            );
            t += pause;
            assert_eq!(b.targets(&x, &[], ev, t), [url("x")]);
            pause = (pause * 2).min(BACKFILL_MAX_PAUSE_SECS);
        }
        assert_eq!(pause, BACKFILL_MAX_PAUSE_SECS, "the cap is reached");
    }

    #[test]
    fn an_accepted_catch_up_ends_the_doubling() {
        let mut b = Backfill::default();
        let ev = EventId::all_zeros();
        let x = l(&["x"]);
        b.pause(&url("x"), 0);
        b.pause(&url("x"), BACKFILL_PAUSE_SECS);
        b.accepted([&url("x")]);
        let t = 10 * BACKFILL_PAUSE_SECS;
        b.pause(&url("x"), t);
        assert_eq!(
            b.targets(&x, &[], ev, t + BACKFILL_PAUSE_SECS),
            [url("x")],
            "back to the short pause"
        );
    }

    #[test]
    fn a_pause_is_never_shortened() {
        let mut b = Backfill::default();
        let ev = EventId::all_zeros();
        for _ in 0..4 {
            b.pause(&url("x"), 0);
        }
        b.accepted([&url("x")]);
        b.pause(&url("x"), 1);
        assert!(b
            .targets(&l(&["x"]), &[], ev, 1 + BACKFILL_PAUSE_SECS)
            .is_empty());
    }

    #[test]
    fn zero_turns_it_off() {
        let mut p = TopUp::new(&l(&["a"]), &l(&["x"]), 0);
        fail(&mut p, "a", MAX_FAILS);
        assert!(p.plan(0).is_empty());
    }
}
