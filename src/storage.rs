//! Crash-safe JSON file storage for kormir, plus nostr publication state.
//!
//! Safety-critical invariants for a DLC oracle:
//! 1. A nonce index is never handed out twice (would leak the oracle key
//!    if both are ever signed). The counter is persisted *before* indexes are
//!    returned.
//! 2. An event is never signed twice with different outcomes (same key leak).
//!    `save_signatures` refuses if signatures already exist.
//!
//! Every mutation is on disk before it returns: as a line in the journal next to the file, see
//! `journal`. Finished events are moved to an append-only archive so the live file stays small.

use crate::blind::{ExitRequestLock, SlotAttestationProof};
use crate::dispute::{DisputeRequest, DisputeResponse};
use crate::journal::{self, Entries, Journal, Missing, Scan};
use crate::peer_api::Envelope;
use crate::round::{RoundKey, RoundOutcome};
use anyhow::{Context, Result};
use kormir::error::Error as KError;
use kormir::storage::{OracleEventData, Storage};
use kormir::{OracleAnnouncement, Signature};
use nostr_sdk::Event;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Signed nostr events for one oracle event and how many relays took them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NostrRecord {
    pub announcement: Option<Event>,
    pub announcement_acks: usize,
    pub attestation: Option<Event>,
    pub attestation_acks: usize,
    #[serde(default)]
    pub social_note: Option<Event>,
    #[serde(default)]
    pub social_note_acks: usize,
    pub last_broadcast: u64,
    /// Relays that accepted the announcement.
    #[serde(default)]
    pub announcement_accepted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// Paid; attestation still to be delivered.
    Pending,
    Delivered,
    /// A donation, nothing owed.
    Tip,
    /// Not accepted (e.g. underpaid). The operator may want to refund it.
    Rejected(String),
    /// Accepted, but the attestation can never be delivered. Refund it.
    Failed(String),
}

/// One zap, keyed by payment hash so that a receipt is only ever counted once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payment {
    pub payment_hash: String,
    pub buyer: String,
    pub event_id: Option<String>,
    pub sats: u64,
    pub created_at: u64,
    pub status: PaymentStatus,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    next_nonce_index: u32,
    events: BTreeMap<String, OracleEventData>,
    #[serde(default)]
    nostr: BTreeMap<String, NostrRecord>,
    /// Events that reached `max_attest_delay` without a reliable price.
    #[serde(default)]
    missed: BTreeSet<String>,
    #[serde(default)]
    payments: BTreeMap<String, Payment>,
    /// Unix timestamp of the last kind-1 social feed post per fiat unit (e.g. "USD").
    #[serde(default)]
    last_social_post: BTreeMap<String, u64>,
    /// Persistent 1-signature-per-vtxo_outpoint lock for Leaf 2 on-demand disputes
    /// (prevents cherry-picking / free-option attacks across multiple timestamps or prices).
    #[serde(default)]
    dispute_locks: BTreeMap<String, DisputeResponse>,
    /// Persistent Phase-1 Blind Oracle exit request locks per `vtxo_outpoint` (v6).
    #[serde(default)]
    exit_locks: BTreeMap<String, ExitRequestLock>,
    /// Draft 5, P1: the set of slot attestations frozen for a slot and quorum, see
    /// `blind::freeze_slot_price`.
    #[serde(default)]
    frozen_slots: BTreeMap<String, Vec<SlotAttestationProof>>,
    /// Draft 5, P5: per `vtxo_outpoint`, the slots this Nostracle moved off, or let a peer's
    /// earlier lock give way on. It never locks, joins or signs them again.
    #[serde(default)]
    fences: BTreeMap<String, BTreeSet<u64>>,
    /// Part C: per `vtxo_outpoint`, the slots that are committed (a peer's `sign-intent`, or a
    /// round that decided to keep the slot). They never give way.
    #[serde(default)]
    committed: BTreeMap<String, BTreeSet<u64>>,
    /// Part C: per `vtxo_outpoint` and committed slot, the requester it was committed for. On
    /// that slot a lock may still move to this requester (a `Cert_2` join), never to another:
    /// the requester sets who pays the fees, so it is part of the payout.
    #[serde(default)]
    committed_requesters: BTreeMap<String, BTreeMap<u64, String>>,
    /// Part C: per `vtxo_outpoint`, the contract terms and the signed `kind: 8882` / `kind: 8881`
    /// records this Nostracle published, to serve its peers directly.
    #[serde(default)]
    coins: BTreeMap<String, CoinRecords>,
    /// Part C, 3.4: per `vtxo_outpoint`, the rounds that decided on a slot.
    #[serde(default)]
    rounds: BTreeMap<String, Vec<StoredRound>>,
    /// Part C: per `vtxo_outpoint` and slot, the `Cert_2` and prices behind a commitment or a
    /// round's keep. Served to peers and parties, so anyone can finish the slot (P4) even when a
    /// malicious Nostracle showed its record to this one only.
    #[serde(default)]
    evidence: BTreeMap<String, BTreeMap<u64, SlotEvidence>>,
    /// Part C, 3.6: the rounds that were running, to go on with after a short restart.
    #[serde(default)]
    running: Vec<crate::rounds::Running>,
    /// Part C, 3.6: when this Nostracle was away for too long to have seen every round (from, to).
    #[serde(default)]
    outages: Vec<(u64, u64)>,
    /// How many absences there were, and when the last one ended. Catching up counts by this
    /// number, not by the time: a clock can be set back.
    #[serde(default)]
    absences: u64,
    #[serde(default)]
    back_at: u64,
    /// Per `vtxo_outpoint`, the number of the last absence it caught up on.
    #[serde(default)]
    caught_up: BTreeMap<String, u64>,
    /// Per `vtxo_outpoint`, the slots that one peer alone says were fenced while this Nostracle
    /// was away. It never signs or promises them.
    #[serde(default)]
    doubts: BTreeMap<String, BTreeMap<u64, StoredRound>>,
}

impl Entries for State {
    fn each(&self, out: &mut Scan) -> serde_json::Result<()> {
        // every field by name: a new one does not compile until it is saved here
        let State {
            next_nonce_index,
            events,
            nostr,
            missed,
            payments,
            last_social_post,
            dispute_locks,
            exit_locks,
            frozen_slots,
            fences,
            committed,
            committed_requesters,
            coins,
            rounds,
            evidence,
            running,
            outages,
            absences,
            back_at,
            caught_up,
            doubts,
        } = self;
        out.entry("next_nonce_index", "", next_nonce_index)?;
        out.entry("missed", "", missed)?;
        out.entry("running", "", running)?;
        out.entry("outages", "", outages)?;
        out.entry("absences", "", absences)?;
        out.entry("back_at", "", back_at)?;
        out.map("events", events)?;
        out.map("nostr", nostr)?;
        out.map("payments", payments)?;
        out.map("last_social_post", last_social_post)?;
        out.map("dispute_locks", dispute_locks)?;
        out.map("exit_locks", exit_locks)?;
        out.map("frozen_slots", frozen_slots)?;
        out.map("fences", fences)?;
        out.map("committed", committed)?;
        out.map("committed_requesters", committed_requesters)?;
        out.map("coins", coins)?;
        out.map("rounds", rounds)?;
        out.map("evidence", evidence)?;
        out.map("caught_up", caught_up)?;
        out.map("doubts", doubts)?;
        Ok(())
    }

    fn set(&mut self, field: &str, key: &str, value: Option<&str>) -> Result<()> {
        fn put<T: DeserializeOwned>(map: &mut BTreeMap<String, T>, key: &str, value: Option<&str>) -> Result<()> {
            match value {
                Some(v) => map.insert(key.to_string(), serde_json::from_str(v)?),
                None => map.remove(key),
            };
            Ok(())
        }
        fn one<T: DeserializeOwned>(to: &mut T, value: Option<&str>) -> Result<()> {
            *to = serde_json::from_str(value.context("no value")?)?;
            Ok(())
        }
        match field {
            "next_nonce_index" => one(&mut self.next_nonce_index, value),
            "missed" => one(&mut self.missed, value),
            "running" => one(&mut self.running, value),
            "outages" => one(&mut self.outages, value),
            "absences" => one(&mut self.absences, value),
            "back_at" => one(&mut self.back_at, value),
            "events" => put(&mut self.events, key, value),
            "nostr" => put(&mut self.nostr, key, value),
            "payments" => put(&mut self.payments, key, value),
            "last_social_post" => put(&mut self.last_social_post, key, value),
            "dispute_locks" => put(&mut self.dispute_locks, key, value),
            "exit_locks" => put(&mut self.exit_locks, key, value),
            "frozen_slots" => put(&mut self.frozen_slots, key, value),
            "fences" => put(&mut self.fences, key, value),
            "committed" => put(&mut self.committed, key, value),
            "committed_requesters" => put(&mut self.committed_requesters, key, value),
            "coins" => put(&mut self.coins, key, value),
            "rounds" => put(&mut self.rounds, key, value),
            "evidence" => put(&mut self.evidence, key, value),
            "caught_up" => put(&mut self.caught_up, key, value),
            "doubts" => put(&mut self.doubts, key, value),
            _ => anyhow::bail!("unknown field"),
        }
    }
}

/// Lock records and attestations of one slot of a coin, as Nostr event JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotEvidence {
    pub lock_records: Vec<String>,
    pub slot_attestations: Vec<SlotAttestationProof>,
}

impl SlotEvidence {
    /// The evidence a contract view or `sign-intent` carries.
    pub fn of(manifest: &DisputeRequest) -> Self {
        Self {
            lock_records: manifest.lock_records.clone(),
            slot_attestations: manifest.slot_attestations.clone(),
        }
    }

    pub fn add(&mut self, other: &Self) {
        for r in &other.lock_records {
            if !self.lock_records.contains(r) {
                self.lock_records.push(r.clone());
            }
        }
        for p in &other.slot_attestations {
            if !self.slot_attestations.contains(p) {
                self.slot_attestations.push(p.clone());
            }
        }
    }
}

/// A round that was decided, with the Nostracles' signed words on its outcome (part C). Two of
/// them are a proof for a Nostracle that missed the round (`round::outcome_proven`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRound {
    pub key: RoundKey,
    pub outcome: RoundOutcome,
    #[serde(default)]
    pub proof: Vec<Envelope>,
}

/// What decides which slot of a coin may be signed, as it was before a change: put back when the
/// change cannot be written, so memory never promises what a restart would forget.
struct CoinBefore {
    key: String,
    lock: Option<ExitRequestLock>,
    signed: Option<DisputeResponse>,
    coin: Option<CoinRecords>,
    fences: Option<BTreeSet<u64>>,
    committed: Option<BTreeSet<u64>>,
    requesters: Option<BTreeMap<u64, String>>,
    rounds: Option<Vec<StoredRound>>,
    evidence: Option<BTreeMap<u64, SlotEvidence>>,
    doubts: Option<BTreeMap<u64, StoredRound>>,
}

impl CoinBefore {
    fn of(st: &State, key: &str) -> Self {
        Self {
            key: key.to_string(),
            lock: st.exit_locks.get(key).cloned(),
            signed: st.dispute_locks.get(key).cloned(),
            coin: st.coins.get(key).cloned(),
            fences: st.fences.get(key).cloned(),
            committed: st.committed.get(key).cloned(),
            requesters: st.committed_requesters.get(key).cloned(),
            rounds: st.rounds.get(key).cloned(),
            evidence: st.evidence.get(key).cloned(),
            doubts: st.doubts.get(key).cloned(),
        }
    }

    fn put_back(self, st: &mut State) {
        fn set<T>(map: &mut BTreeMap<String, T>, key: &str, old: Option<T>) {
            match old {
                Some(v) => map.insert(key.to_string(), v),
                None => map.remove(key),
            };
        }
        set(&mut st.exit_locks, &self.key, self.lock);
        set(&mut st.dispute_locks, &self.key, self.signed);
        set(&mut st.coins, &self.key, self.coin);
        set(&mut st.fences, &self.key, self.fences);
        set(&mut st.committed, &self.key, self.committed);
        set(&mut st.committed_requesters, &self.key, self.requesters);
        set(&mut st.rounds, &self.key, self.rounds);
        set(&mut st.evidence, &self.key, self.evidence);
        set(&mut st.doubts, &self.key, self.doubts);
    }
}

/// What a Nostracle keeps of one coin for its peers (part C).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoinRecords {
    /// The contract terms, as both parties signed them (without lock records and attestations).
    pub manifest: DisputeRequest,
    /// Its own signed records for the coin, as Nostr event JSON, per logical key
    /// (`8882|slot|requester`, `8881|leaf|stage`): signed once, sent again after a restart.
    pub records: BTreeMap<String, String>,
}

/// Cheap to clone: clones share one state (part C: the peer API reads it from its own tasks).
#[derive(Clone)]
pub struct FileStorage {
    path: PathBuf,
    state: Arc<Mutex<State>>,
    journal: Arc<Mutex<Journal>>,
}

pub fn maturity(ev: &OracleEventData) -> u64 {
    ev.announcement.oracle_event.event_maturity_epoch as u64
}

impl State {
    /// A slot of `key` other than `slot` that is committed and not fenced. At most one slot of a
    /// coin is committed at a time: a Nostracle that promised one slot never helps another.
    fn other_commitment(&self, key: &str, slot: u64) -> Option<u64> {
        let fenced = self.fences.get(key);
        self.committed
            .get(key)?
            .iter()
            .copied()
            .find(|c| *c != slot && !fenced.is_some_and(|f| f.contains(c)))
    }

    /// See `FileStorage::is_caught_up`.
    fn caught_up_on(&self, key: &str, opened_at: u64) -> bool {
        self.dispute_locks.contains_key(key)
            || self.outages.last().is_none_or(|(_, end)| opened_at > *end)
            || self.caught_up.get(key) == Some(&self.absences)
    }

    /// The requester a `requester` round picked for `slot`.
    fn picked(&self, key: &str, slot: u64) -> Option<&String> {
        self.rounds.get(key)?.iter().find_map(|r| match &r.outcome {
            RoundOutcome::Keep { requester, .. }
                if r.key.slot == slot && r.key.reason == crate::round::Reason::Requester =>
            {
                Some(requester)
            }
            _ => None,
        })
    }
}

impl FileStorage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path.as_ref(), Missing::Refuse)
    }

    /// Open a db file restored from a backup, also when its journal is gone. Only to skip the
    /// nonce counter ahead (`bump_nonces`) before anything else.
    pub fn open_restored(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path.as_ref(), Missing::Accept)
    }

    fn open_with(path: &Path, missing: Missing) -> Result<Self> {
        let state = if path.exists() {
            journal::load(path, missing)?
        } else {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            State::default()
        };
        Ok(Self {
            path: path.to_path_buf(),
            state: Arc::new(Mutex::new(state)),
            journal: Arc::new(Mutex::new(Journal::new(path))),
        })
    }

    /// Create an empty database file; fails if one exists.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        anyhow::ensure!(!path.exists(), "{path:?} already exists");
        let journal = journal::journal_path(path);
        anyhow::ensure!(!journal.exists(), "{journal:?} is there without {path:?}");
        let s = Self::open(path)?;
        s.persist(&s.state.lock().unwrap())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(s)
    }

    pub fn archive_path(&self) -> PathBuf {
        self.path.with_extension("archive.jsonl")
    }

    /// Put what changed on disk.
    fn persist(&self, state: &State) -> Result<(), KError> {
        self.journal.lock().unwrap().save(state).map_err(|e| {
            log::error!("persist {:?}: {e:#}", self.path);
            KError::StorageFailure
        })
    }

    /// Write the whole state to a new file that versions before the journal can read.
    pub fn export(&self, to: &Path) -> Result<()> {
        journal::write_plain(&*self.state.lock().unwrap(), to)
    }

    /// Write the state, or put `before` back when that fails.
    fn persist_or_undo(&self, st: &mut State, before: CoinBefore) -> Result<()> {
        self.persist(st).map_err(|e| {
            before.put_back(st);
            anyhow::anyhow!("{e}")
        })
    }

    pub fn list_events(&self) -> Vec<OracleEventData> {
        self.state
            .lock()
            .unwrap()
            .events
            .values()
            .cloned()
            .collect()
    }

    pub fn next_nonce_index(&self) -> u32 {
        self.state.lock().unwrap().next_nonce_index
    }

    pub fn nostr_record(&self, event_id: &str) -> NostrRecord {
        self.state
            .lock()
            .unwrap()
            .nostr
            .get(event_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn update_nostr(&self, event_id: &str, f: impl FnOnce(&mut NostrRecord)) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        f(st.nostr.entry(event_id.to_string()).or_default());
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Like `update_nostr`, but in memory only: call `save` once the batch is done. Only for
    /// bookkeeping that is cheap to lose, such as relay acks: a crash before `save` means those
    /// events are sent once more. A write per event is a sync per event, which made a catch-up
    /// after an outage slow.
    pub fn update_nostr_unsaved(&self, event_id: &str, f: impl FnOnce(&mut NostrRecord)) {
        let mut st = self.state.lock().unwrap();
        f(st.nostr.entry(event_id.to_string()).or_default());
    }

    /// Write the state to disk now.
    pub fn save(&self) -> Result<()> {
        let st = self.state.lock().unwrap();
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub fn last_social_post(&self, unit: &str) -> u64 {
        self.state
            .lock()
            .unwrap()
            .last_social_post
            .get(unit)
            .copied()
            .unwrap_or(0)
    }

    pub fn set_last_social_post(&self, unit: &str, t: u64) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.last_social_post.insert(unit.to_string(), t);
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Look up any previously signed Leaf 2 dispute response for `vtxo_outpoint`.
    pub fn get_dispute_lock(&self, vtxo_outpoint: &str) -> Option<DisputeResponse> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state.lock().unwrap().dispute_locks.get(&key).cloned()
    }

    /// Atomically record the first signed Leaf 2 dispute response for `vtxo_outpoint`.
    /// If already locked, refuses to overwrite (returns the existing locked response).
    pub fn record_dispute_lock(
        &self,
        vtxo_outpoint: &str,
        resp: DisputeResponse,
    ) -> Result<DisputeResponse> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.dispute_locks.get(&key) {
            return Ok(existing.clone());
        }
        let before = CoinBefore::of(&st, &key);
        st.dispute_locks.insert(key, resp.clone());
        self.persist_or_undo(&mut st, before)?;
        Ok(resp)
    }

    /// Overwrite the dispute lock of `vtxo_outpoint`: only when an Ark stage-1 lock moves on, to
    /// its checkpoint stage or to the L1 payout of the same slot (`dispute::is_ark_stage_one`).
    pub fn replace_dispute_lock(
        &self,
        vtxo_outpoint: &str,
        resp: DisputeResponse,
    ) -> Result<DisputeResponse> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        let before = CoinBefore::of(&st, &key);
        st.dispute_locks.insert(key, resp.clone());
        self.persist_or_undo(&mut st, before)?;
        Ok(resp)
    }

    /// The attestation set frozen under `key`, if any.
    pub fn get_frozen_slot(&self, key: &str) -> Option<Vec<SlotAttestationProof>> {
        self.state.lock().unwrap().frozen_slots.get(key).cloned()
    }

    /// Freeze `proofs` under `key` unless a set is frozen there already; returns the frozen set.
    pub fn freeze_slot(
        &self,
        key: &str,
        proofs: Vec<SlotAttestationProof>,
    ) -> Result<Vec<SlotAttestationProof>> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.frozen_slots.get(key) {
            return Ok(existing.clone());
        }
        st.frozen_slots.insert(key.to_string(), proofs.clone());
        if let Err(e) = self.persist(&st) {
            st.frozen_slots.remove(key);
            anyhow::bail!("{e}");
        }
        Ok(proofs)
    }

    /// Look up any Phase-1 Blind Oracle exit lock for `vtxo_outpoint`.
    pub fn get_exit_lock(&self, vtxo_outpoint: &str) -> Option<ExitRequestLock> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state.lock().unwrap().exit_locks.get(&key).cloned()
    }

    /// Atomically record the first Phase-1 Blind Oracle exit lock for `vtxo_outpoint`.
    pub fn record_exit_lock(
        &self,
        vtxo_outpoint: &str,
        lock: ExitRequestLock,
    ) -> Result<ExitRequestLock> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.exit_locks.get(&key) {
            return Ok(existing.clone());
        }
        let before = CoinBefore::of(&st, &key);
        st.exit_locks.insert(key, lock.clone());
        self.persist_or_undo(&mut st, before)?;
        Ok(lock)
    }

    /// Replace an expired, abandoned (< k oracles, no Phase-2 DisputeLock) exit lock.
    pub fn replace_exit_lock(
        &self,
        vtxo_outpoint: &str,
        lock: ExitRequestLock,
    ) -> Result<ExitRequestLock> {
        self.fence_and_lock(vtxo_outpoint, lock, true, &[])
    }

    /// Draft 5, P5: write `lock` and fence `fence` in one step, so a crash can never leave a
    /// moved lock without its fence. `replace`: replace an existing lock; otherwise an existing
    /// lock is returned as it is and nothing is written.
    pub fn fence_and_lock(
        &self,
        vtxo_outpoint: &str,
        lock: ExitRequestLock,
        replace: bool,
        fence: &[u64],
    ) -> Result<ExitRequestLock> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        if !replace {
            if let Some(existing) = st.exit_locks.get(&key) {
                return Ok(existing.clone());
            }
        }
        // Part C: under one lock with the write, so a fence or commit taken meanwhile is seen
        // (Antigravity's review of PR 41). Never a lock on a fenced slot, never a fence on, or a
        // move off, a committed slot.
        let fenced = st.fences.get(&key);
        let committed = st.committed.get(&key);
        anyhow::ensure!(
            !fenced.is_some_and(|f| f.contains(&lock.target_slot_epoch)),
            "slot {} of {key} is fenced",
            lock.target_slot_epoch
        );
        if let Some(c) = st.other_commitment(&key, lock.target_slot_epoch) {
            anyhow::bail!("slot {c} of {key} is committed");
        }
        // a move to another slot, or to another requester on the same slot
        let moved_off = st
            .exit_locks
            .get(&key)
            .filter(|e| {
                replace
                    && (e.target_slot_epoch != lock.target_slot_epoch
                        || !e
                            .requester_pubkey_hex
                            .trim()
                            .eq_ignore_ascii_case(lock.requester_pubkey_hex.trim()))
            })
            .map(|e| e.target_slot_epoch);
        // another requester on the same slot is no move when the slot was committed for it
        let to_committed = st
            .committed_requesters
            .get(&key)
            .and_then(|m| m.get(&lock.target_slot_epoch))
            .is_some_and(|r| r.eq_ignore_ascii_case(lock.requester_pubkey_hex.trim()));
        let moved_off = moved_off.filter(|s| !(*s == lock.target_slot_epoch && to_committed));
        if let Some(c) = committed {
            let hit = fence.iter().chain(moved_off.iter()).find(|s| c.contains(s));
            anyhow::ensure!(hit.is_none(), "slot {} of {key} is committed", hit.unwrap());
        }
        let before = CoinBefore::of(&st, &key);
        if !fence.is_empty() {
            st.fences
                .entry(key.clone())
                .or_default()
                .extend(fence.iter().copied());
        }
        st.exit_locks.insert(key, lock.clone());
        self.persist_or_undo(&mut st, before)?;
        Ok(lock)
    }

    /// Fence `slot` for `vtxo_outpoint` without a new lock (part C: a round decided to fence it).
    /// Refused for a committed slot.
    pub fn fence_slot(&self, vtxo_outpoint: &str, slot: u64) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        anyhow::ensure!(
            !st.committed.get(&key).is_some_and(|c| c.contains(&slot)),
            "slot {slot} of {key} is committed"
        );
        let before = CoinBefore::of(&st, &key);
        if st.fences.entry(key).or_default().insert(slot) {
            self.persist_or_undo(&mut st, before)?;
        }
        Ok(())
    }

    /// Mark `slot` of `vtxo_outpoint` committed (part C). Refused for a fenced slot.
    ///
    /// The slot is committed for `requester` (empty: none named). Refused when it is fenced, or
    /// committed for another requester already.
    pub fn commit_slot(&self, vtxo_outpoint: &str, slot: u64, requester: &str) -> Result<()> {
        self.commit_slot_on(vtxo_outpoint, slot, requester, &SlotEvidence::default())
    }

    /// `commit_slot`, keeping what shows that the slot may be committed. Refused while another
    /// slot of the coin is committed: only a round moves a commitment.
    pub fn commit_slot_on(
        &self,
        vtxo_outpoint: &str,
        slot: u64,
        requester: &str,
        evidence: &SlotEvidence,
    ) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let requester = requester.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        anyhow::ensure!(
            !st.fences.get(&key).is_some_and(|f| f.contains(&slot)),
            "slot {slot} of {key} is fenced"
        );
        if let Some(r) = st
            .committed_requesters
            .get(&key)
            .and_then(|m| m.get(&slot))
            .filter(|r| !requester.is_empty() && **r != requester)
        {
            anyhow::bail!("slot {slot} of {key} is committed for requester {r}");
        }
        if let Some(c) = st.other_commitment(&key, slot) {
            anyhow::bail!("slot {c} of {key} is committed, not slot {slot}");
        }
        let before = CoinBefore::of(&st, &key);
        let mut changed = st.committed.entry(key.clone()).or_default().insert(slot);
        if !requester.is_empty() {
            changed |= st
                .committed_requesters
                .entry(key.clone())
                .or_default()
                .insert(slot, requester)
                .is_none();
        }
        if changed {
            st.evidence
                .entry(key)
                .or_default()
                .entry(slot)
                .or_default()
                .add(evidence);
            self.persist_or_undo(&mut st, before)?;
        }
        Ok(())
    }

    /// Store what a round decided, and do it, in one write (part C, 3.4): fence the slot, or
    /// commit it for the requester the round kept.
    ///
    /// A round may move a commitment to the other requester, never once this Nostracle signed.
    /// Anything that contradicts what it already did is refused and nothing is written: that
    /// cannot happen while the honest Nostracles reach each other, so it fails closed.
    ///
    /// A slot that is kept with its prices also takes the place of an unsigned commitment to a
    /// later slot of the coin: the earliest slot wins. Never of one to an earlier slot, which a
    /// peer may have signed on this Nostracle's word. The outcome is then stored, so the round
    /// ends, but this Nostracle stays committed to the earlier slot
    /// (Antigravity's review of PR 45).
    ///
    /// Of two rounds that kept the slot for different requesters, the `requester` round counts,
    /// whichever came last: every honest Nostracle then ends at the same one.
    pub fn apply_round(
        &self,
        round: &RoundKey,
        outcome: &RoundOutcome,
        evidence: &SlotEvidence,
    ) -> Result<()> {
        self.apply(round, outcome, evidence, false)
    }

    /// `apply_round` for an outcome that the words of two Nostracles prove and that was decided
    /// while this one was away. At least one of them is honest, so it also ends a promise that
    /// this Nostracle made and did not sign.
    pub fn adopt_round(
        &self,
        round: &RoundKey,
        outcome: &RoundOutcome,
        evidence: &SlotEvidence,
    ) -> Result<()> {
        self.apply(round, outcome, evidence, true)
    }

    fn apply(
        &self,
        round: &RoundKey,
        outcome: &RoundOutcome,
        evidence: &SlotEvidence,
        proven: bool,
    ) -> Result<()> {
        let key = round.outpoint.trim().to_lowercase();
        let slot = round.slot;
        let mut st = self.state.lock().unwrap();
        if let Some(r) = st
            .rounds
            .get(&key)
            .into_iter()
            .flatten()
            .find(|r| r.key == *round)
        {
            anyhow::ensure!(
                r.outcome == *outcome,
                "a round on slot {slot} of {key} was decided differently before"
            );
            return Ok(());
        }
        let fenced = st.fences.get(&key).is_some_and(|f| f.contains(&slot));
        let committed = st.committed.get(&key).is_some_and(|c| c.contains(&slot));
        // the requester this Nostracle signed the slot for, if it did
        let signed_for = st
            .exit_locks
            .get(&key)
            .filter(|l| l.target_slot_epoch == slot && st.dispute_locks.contains_key(&key))
            .map(|l| l.requester_pubkey_hex.trim().to_lowercase());
        let signed_slot = st
            .exit_locks
            .get(&key)
            .filter(|_| st.dispute_locks.contains_key(&key))
            .map(|l| l.target_slot_epoch);
        let promised = st.other_commitment(&key, slot);
        let holds_earlier = signed_slot.into_iter().chain(promised).any(|s| s < slot);
        match outcome {
            RoundOutcome::Fence => anyhow::ensure!(
                (!committed || proven) && signed_for.is_none(),
                "a round fenced slot {slot} of {key}, which is committed here"
            ),
            RoundOutcome::Keep { requester, priced } => {
                anyhow::ensure!(
                    !fenced,
                    "a round kept slot {slot} of {key}, which is fenced here"
                );
                let requester = st.picked(&key, slot).unwrap_or(requester);
                anyhow::ensure!(
                    signed_for
                        .as_ref()
                        .is_none_or(|r| r.eq_ignore_ascii_case(requester.trim())),
                    "a round kept slot {slot} of {key} for {requester}; it is signed for {} here",
                    signed_for.as_deref().unwrap_or_default()
                );
                anyhow::ensure!(
                    !priced || signed_slot.is_none_or(|s| s <= slot),
                    "a round kept slot {slot} of {key}; a later slot is signed here"
                );
            }
        }
        let before = CoinBefore::of(&st, &key);
        match outcome {
            RoundOutcome::Fence => {
                st.fences.entry(key.clone()).or_default().insert(slot);
                if let Some(all) = st.committed.get_mut(&key) {
                    all.remove(&slot);
                }
                if let Some(all) = st.committed_requesters.get_mut(&key) {
                    all.remove(&slot);
                }
                // fenced here too: nothing left to doubt
                if let Some(all) = st.doubts.get_mut(&key) {
                    all.remove(&slot);
                }
            }
            RoundOutcome::Keep { priced: true, .. } if holds_earlier => {
                log::warn!("{key}: a round kept slot {slot}, but an earlier one is committed here");
            }
            RoundOutcome::Keep {
                requester,
                priced: true,
            } => {
                let requester = st.picked(&key, slot).unwrap_or(requester).clone();
                if let Some(c) = st.other_commitment(&key, slot) {
                    log::info!("{key}: a round moved the commitment from slot {c} to {slot}");
                    if let Some(all) = st.committed.get_mut(&key) {
                        all.remove(&c);
                    }
                    if let Some(all) = st.committed_requesters.get_mut(&key) {
                        all.remove(&c);
                    }
                }
                st.committed.entry(key.clone()).or_default().insert(slot);
                st.committed_requesters
                    .entry(key.clone())
                    .or_default()
                    .insert(slot, requester.trim().to_lowercase());
            }
            // locked but not priced: an `unpriceable` round may still fence it
            RoundOutcome::Keep { priced: false, .. } => {}
        }
        // kept for a fence too: its lock records say whose request it was (the 2 hours of P5)
        st.evidence
            .entry(key.clone())
            .or_default()
            .entry(slot)
            .or_default()
            .add(evidence);
        st.rounds.entry(key).or_default().push(StoredRound {
            key: round.clone(),
            outcome: outcome.clone(),
            proof: vec![],
        });
        self.persist_or_undo(&mut st, before)
    }

    /// Add a Nostracle's signed word to a decided round, one per signer. The caller checked it.
    pub fn add_round_proof(&self, round: &RoundKey, word: Envelope) -> Result<()> {
        let key = round.outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        let before = CoinBefore::of(&st, &key);
        let Some(r) = st
            .rounds
            .get_mut(&key)
            .and_then(|rs| rs.iter_mut().find(|r| r.key == *round))
        else {
            anyhow::bail!("no such round was decided here");
        };
        if r.proof
            .iter()
            .any(|w| w.signer.eq_ignore_ascii_case(&word.signer))
        {
            return Ok(());
        }
        r.proof.push(word);
        self.persist_or_undo(&mut st, before)
    }

    /// What this Nostracle keeps for `slot` of `vtxo_outpoint` (`SlotEvidence`).
    pub fn evidence_for(&self, vtxo_outpoint: &str, slot: u64) -> SlotEvidence {
        self.all_evidence(vtxo_outpoint)
            .remove(&slot)
            .unwrap_or_default()
    }

    pub fn all_evidence(&self, vtxo_outpoint: &str) -> BTreeMap<u64, SlotEvidence> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        st.evidence.get(&key).cloned().unwrap_or_default()
    }

    /// The slot of `vtxo_outpoint` that is committed and not fenced, with its requester.
    pub fn commitment(&self, vtxo_outpoint: &str) -> Option<(u64, String)> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        // slots are multiples of the interval, so `u64::MAX` is none of them
        let slot = st.other_commitment(&key, u64::MAX)?;
        let requester = st
            .committed_requesters
            .get(&key)
            .and_then(|m| m.get(&slot))
            .cloned()
            .unwrap_or_default();
        Some((slot, requester))
    }

    /// Whether a round kept `slot` of `vtxo_outpoint` with its prices. Every honest Nostracle is
    /// then committed to it or to an earlier slot, never to a later one.
    pub fn kept_with_prices(&self, vtxo_outpoint: &str, slot: u64) -> bool {
        self.rounds_for(vtxo_outpoint).iter().any(|r| {
            r.key.slot == slot && matches!(r.outcome, RoundOutcome::Keep { priced: true, .. })
        })
    }

    /// The requester that a `requester` round picked for `slot` of `vtxo_outpoint`, if one ran.
    pub fn picked_requester(&self, vtxo_outpoint: &str, slot: u64) -> Option<String> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state
            .lock()
            .unwrap()
            .picked(&key, slot)
            .map(|r| r.trim().to_lowercase())
    }

    /// The rounds decided for `vtxo_outpoint` (part C).
    pub fn rounds_for(&self, vtxo_outpoint: &str) -> Vec<StoredRound> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        st.rounds.get(&key).cloned().unwrap_or_default()
    }

    /// The requester `slot` of `vtxo_outpoint` was committed for, if one was named.
    pub fn committed_requester(&self, vtxo_outpoint: &str, slot: u64) -> Option<String> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state
            .lock()
            .unwrap()
            .committed_requesters
            .get(&key)?
            .get(&slot)
            .cloned()
    }

    /// Whether `slot` of `vtxo_outpoint` is committed (part C).
    pub fn is_committed(&self, vtxo_outpoint: &str, slot: u64) -> bool {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state
            .lock()
            .unwrap()
            .committed
            .get(&key)
            .is_some_and(|c| c.contains(&slot))
    }

    /// Keep a signed record this Nostracle published for `vtxo_outpoint` under `record_key`, with
    /// the coin's terms (part C). The lock records and attestations of `manifest` are not kept
    /// with the terms. A record already kept under that key stays.
    pub fn keep_coin_record(
        &self,
        vtxo_outpoint: &str,
        manifest: &DisputeRequest,
        record_key: &str,
        record_json: &str,
    ) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        let mut terms = manifest.clone();
        terms.lock_records.clear();
        terms.slot_attestations.clear();
        let before = CoinBefore::of(&st, &key);
        let coin = st.coins.entry(key).or_insert_with(|| CoinRecords {
            manifest: terms,
            records: BTreeMap::new(),
        });
        if !coin.records.contains_key(record_key) {
            coin.records
                .insert(record_key.to_string(), record_json.to_string());
            self.persist_or_undo(&mut st, before)?;
        }
        Ok(())
    }

    /// Keep the terms of a coin this Nostracle has no record of, learned from a round (part C).
    pub fn keep_terms(&self, vtxo_outpoint: &str, manifest: &DisputeRequest) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        if st.coins.contains_key(&key) {
            return Ok(());
        }
        let mut terms = manifest.clone();
        terms.lock_records.clear();
        terms.slot_attestations.clear();
        st.coins.insert(
            key.clone(),
            CoinRecords {
                manifest: terms,
                records: BTreeMap::new(),
            },
        );
        self.persist(&st).map_err(|e| {
            st.coins.remove(&key);
            anyhow::anyhow!("{e}")
        })
    }

    /// The rounds to go on with after a restart.
    pub fn running_rounds(&self) -> Vec<crate::rounds::Running> {
        self.state.lock().unwrap().running.clone()
    }

    pub fn save_running_rounds(&self, running: Vec<crate::rounds::Running>) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let before = std::mem::replace(&mut st.running, running);
        self.persist(&st).map_err(|e| {
            st.running = before;
            anyhow::anyhow!("{e}")
        })
    }

    fn alive_path(&self) -> PathBuf {
        self.path.with_extension("alive")
    }

    /// Note that this Nostracle was up, and its peers could reach it, at `t`. A small file of its
    /// own, as it is written every few seconds. Lost or old only means catching up once more.
    pub fn note_alive(&self, t: u64) -> Result<()> {
        std::fs::write(self.alive_path(), t.to_string())?;
        Ok(())
    }

    /// When it was last noted. `None` for a database without any coin: there is nothing to miss.
    pub fn last_alive(&self) -> Option<u64> {
        let noted = std::fs::read_to_string(self.alive_path())
            .ok()
            .and_then(|s| s.trim().parse().ok());
        let st = self.state.lock().unwrap();
        let any = !st.coins.is_empty() || !st.exit_locks.is_empty() || !st.running.is_empty();
        noted.or(any.then_some(0))
    }

    /// Note that this Nostracle may have missed what its peers decided from `from` to `to`, and
    /// that it is back at `back_at` (before `to` when the clock was set back).
    pub fn note_outage(&self, from: u64, to: u64, back_at: u64) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let before = (st.outages.clone(), st.absences, st.back_at);
        match st.outages.last_mut() {
            Some((start, end)) if from <= *end => {
                *start = from.min(*start);
                *end = to.max(*end);
            }
            _ => st.outages.push((from, to)),
        }
        // longer ago than any contract runs
        st.outages
            .retain(|(_, end)| end.saturating_add(400 * 86_400) >= to);
        st.absences += 1;
        st.back_at = back_at;
        self.persist(&st).map_err(|e| {
            (st.outages, st.absences, st.back_at) = before;
            anyhow::anyhow!("{e}")
        })
    }

    pub fn outages(&self) -> Vec<(u64, u64)> {
        self.state.lock().unwrap().outages.clone()
    }

    /// The number of the last absence (0: none) and when it ended.
    pub fn last_absence(&self) -> (u64, u64) {
        let st = self.state.lock().unwrap();
        (st.absences, st.back_at)
    }

    /// Whether this Nostracle knows what its peers decided on the coin: it was never away since
    /// the contract opened, or it caught up afterwards. Nothing they decided changes a coin it
    /// signed.
    pub fn is_caught_up(&self, vtxo_outpoint: &str, opened_at: u64) -> bool {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state.lock().unwrap().caught_up_on(&key, opened_at)
    }

    /// It caught up on the last absence.
    pub fn note_caught_up(&self, vtxo_outpoint: &str) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        let absence = st.absences;
        let before = st.caught_up.insert(key.clone(), absence);
        self.persist(&st).map_err(|e| {
            match before {
                Some(b) => st.caught_up.insert(key, b),
                None => st.caught_up.remove(&key),
            };
            anyhow::anyhow!("{e}")
        })
    }

    /// The terms of the coins this Nostracle has not signed and still has to catch up on.
    pub fn coins_behind(&self) -> Vec<DisputeRequest> {
        let st = self.state.lock().unwrap();
        st.coins
            .iter()
            .filter(|(k, c)| {
                c.manifest.manifest_version >= 6 && !st.caught_up_on(k, c.manifest.opened_at)
            })
            .map(|(_, c)| c.manifest.clone())
            .collect()
    }

    /// One peer says that the round `claim` fenced its slot; nobody confirms it.
    pub fn doubt_slot(&self, claim: StoredRound) -> Result<()> {
        let outpoint = claim.key.outpoint.clone();
        self.doubt_slots(&outpoint, vec![claim])
    }

    /// `doubt_slot` for several slots of one coin, in one write. Does nothing for a signed coin:
    /// its payout must stay available.
    pub fn doubt_slots(&self, vtxo_outpoint: &str, claims: Vec<StoredRound>) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        if claims.is_empty() || st.dispute_locks.contains_key(&key) {
            return Ok(());
        }
        let before = CoinBefore::of(&st, &key);
        st.doubts
            .entry(key)
            .or_default()
            .extend(claims.into_iter().map(|c| (c.key.slot, c)));
        self.persist_or_undo(&mut st, before)
    }

    pub fn doubt_on(&self, vtxo_outpoint: &str, slot: u64) -> Option<StoredRound> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        st.doubts.get(&key)?.get(&slot).cloned()
    }

    /// Keep what a peer showed about `slot`. The caller checked it.
    pub fn add_evidence(
        &self,
        vtxo_outpoint: &str,
        slot: u64,
        evidence: &SlotEvidence,
    ) -> Result<()> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let mut st = self.state.lock().unwrap();
        let before = CoinBefore::of(&st, &key);
        st.evidence
            .entry(key)
            .or_default()
            .entry(slot)
            .or_default()
            .add(evidence);
        self.persist_or_undo(&mut st, before)
    }

    /// Whether a round fenced `slot` of `vtxo_outpoint` (part C).
    pub fn fenced_by_round(&self, vtxo_outpoint: &str, slot: u64) -> bool {
        self.rounds_for(vtxo_outpoint)
            .iter()
            .any(|r| r.key.slot == slot && r.outcome == RoundOutcome::Fence)
    }

    /// The record kept under `record_key` for `vtxo_outpoint` (part C), if any.
    pub fn coin_record(&self, vtxo_outpoint: &str, record_key: &str) -> Option<String> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state
            .lock()
            .unwrap()
            .coins
            .get(&key)?
            .records
            .get(record_key)
            .cloned()
    }

    /// The slots fenced for `vtxo_outpoint` (part C).
    pub fn fences_for(&self, vtxo_outpoint: &str) -> Vec<u64> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        st.fences
            .get(&key)
            .map(|f| f.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The slots committed for `vtxo_outpoint` (part C).
    pub fn committed_for(&self, vtxo_outpoint: &str) -> Vec<u64> {
        let key = vtxo_outpoint.trim().to_lowercase();
        let st = self.state.lock().unwrap();
        st.committed
            .get(&key)
            .map(|c| c.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The price sets frozen for `slot` in `currency`, per frozen key (one per threshold and
    /// quorum, see `blind::frozen_slot_key`).
    pub fn frozen_sets_for(
        &self,
        currency: &str,
        slot: u64,
    ) -> BTreeMap<String, Vec<SlotAttestationProof>> {
        let prefix = format!("{}|{slot}|", currency.trim().to_uppercase());
        let st = self.state.lock().unwrap();
        st.frozen_slots
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// What this Nostracle keeps of `vtxo_outpoint` for its peers (part C).
    pub fn coin_records(&self, vtxo_outpoint: &str) -> Option<CoinRecords> {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state.lock().unwrap().coins.get(&key).cloned()
    }

    /// Whether this Nostracle fenced `slot` for `vtxo_outpoint` (draft 5, P5).
    pub fn is_fenced(&self, vtxo_outpoint: &str, slot: u64) -> bool {
        let key = vtxo_outpoint.trim().to_lowercase();
        self.state
            .lock()
            .unwrap()
            .fences
            .get(&key)
            .is_some_and(|f| f.contains(&slot))
    }

    pub fn is_missed(&self, event_id: &str) -> bool {
        self.state.lock().unwrap().missed.contains(event_id)
    }

    pub fn mark_missed(&self, event_id: &str) -> Result<()> {
        self.mark_missed_all(&[event_id.to_string()])
    }

    /// Mark these events missed with one write, however many there are.
    pub fn mark_missed_all(&self, event_ids: &[String]) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let mut changed = false;
        for id in event_ids {
            changed |= st.missed.insert(id.clone());
        }
        if changed {
            self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Ok(())
    }

    pub fn missed(&self) -> Vec<String> {
        self.state.lock().unwrap().missed.iter().cloned().collect()
    }

    pub fn has_payment(&self, payment_hash: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .payments
            .contains_key(payment_hash)
    }

    pub fn insert_payment(&self, payment: Payment) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.payments
            .entry(payment.payment_hash.clone())
            .or_insert(payment);
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub fn payments(&self) -> Vec<Payment> {
        self.state
            .lock()
            .unwrap()
            .payments
            .values()
            .cloned()
            .collect()
    }

    pub fn set_payment_status(&self, payment_hash: &str, status: PaymentStatus) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let p = st
            .payments
            .get_mut(payment_hash)
            .ok_or_else(|| anyhow::anyhow!("unknown payment {payment_hash}"))?;
        p.status = status;
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Skip the nonce counter ahead. Run after restoring an older backup so
    /// that nonces handed out after the backup are never reused.
    pub fn bump_nonces(&self, by: u32) -> Result<u32> {
        let mut st = self.state.lock().unwrap();
        st.next_nonce_index = st
            .next_nonce_index
            .checked_add(by)
            .filter(|n| *n < (1 << 31))
            .ok_or_else(|| anyhow::anyhow!("nonce index would overflow"))?;
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(st.next_nonce_index)
    }

    /// Move finished payments older than `cutoff` to the archive file.
    /// `cutoff` must be older than the zap receipt scan window, or a replayed
    /// receipt could be counted again.
    pub fn archive_payments_before(&self, cutoff: u64) -> Result<usize> {
        let mut st = self.state.lock().unwrap();
        let old: Vec<String> = st
            .payments
            .values()
            .filter(|p| p.created_at < cutoff && p.status != PaymentStatus::Pending)
            .map(|p| p.payment_hash.clone())
            .collect();
        if old.is_empty() {
            return Ok(0);
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.archive_path())?;
        for id in &old {
            writeln!(
                f,
                "{}",
                serde_json::json!({ "payment": st.payments.get(id) })
            )?;
        }
        f.sync_all()?;
        for id in &old {
            st.payments.remove(id);
        }
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(old.len())
    }

    /// Move events with maturity before `cutoff` to the archive file.
    /// Returns how many were archived.
    pub fn archive_before(&self, cutoff: u64) -> Result<usize> {
        let mut st = self.state.lock().unwrap();
        let old: Vec<String> = st
            .events
            .values()
            .filter(|e| maturity(e) < cutoff)
            // keep events a buyer is still waiting for
            .filter(|e| {
                !st.payments.values().any(|p| {
                    p.status == PaymentStatus::Pending
                        && p.event_id.as_deref() == Some(e.event_id.as_str())
                })
            })
            .map(|e| e.event_id.clone())
            .collect();
        if old.is_empty() {
            return Ok(0);
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.archive_path())?;
        for id in &old {
            let ev = st.events.get(id).unwrap();
            let line = serde_json::json!({
                "event": ev,
                "nostr": st.nostr.get(id),
                "missed": st.missed.contains(id),
            });
            writeln!(f, "{line}")?;
        }
        f.sync_all()?;
        for id in &old {
            st.events.remove(id);
            st.nostr.remove(id);
            st.missed.remove(id);
        }
        self.persist(&st).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(old.len())
    }
}

impl Storage for FileStorage {
    async fn get_next_nonce_indexes(&self, num: usize) -> Result<Vec<u32>, KError> {
        let mut st = self.state.lock().unwrap();
        let start = st.next_nonce_index;
        let end = start
            .checked_add(num as u32)
            .filter(|n| *n < (1 << 31)) // hardened derivation limit
            .ok_or(KError::Internal)?;
        st.next_nonce_index = end;
        self.persist(&st)?;
        Ok((start..end).collect())
    }

    async fn save_announcement(
        &self,
        announcement: OracleAnnouncement,
        indexes: Vec<u32>,
    ) -> Result<String, KError> {
        let mut st = self.state.lock().unwrap();
        let event_id = announcement.oracle_event.event_id.clone();
        if st.events.contains_key(&event_id) {
            log::error!("announcement {event_id} already exists");
            return Err(KError::Internal);
        }
        st.events.insert(
            event_id.clone(),
            OracleEventData {
                event_id: event_id.clone(),
                announcement,
                indexes,
                signatures: Vec::new(),
                announcement_event_id: None,
                attestation_event_id: None,
            },
        );
        self.persist(&st)?;
        Ok(event_id)
    }

    async fn save_signatures(
        &self,
        event_id: String,
        sigs: Vec<(String, Signature)>,
    ) -> Result<OracleEventData, KError> {
        let mut st = self.state.lock().unwrap();
        let ev = st.events.get_mut(&event_id).ok_or(KError::NotFound)?;
        if !ev.signatures.is_empty() {
            return Err(KError::EventAlreadySigned);
        }
        ev.signatures = sigs;
        let out = ev.clone();
        self.persist(&st)?;
        Ok(out)
    }

    async fn get_event(&self, event_id: String) -> Result<Option<OracleEventData>, KError> {
        Ok(self.state.lock().unwrap().events.get(&event_id).cloned())
    }
}
