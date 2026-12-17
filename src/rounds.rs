//! Build step 3, part C3b (`drafts/part-c-design.md`, 3.4): runs the rounds of [`crate::round`].
//! It keeps the running ones, builds this Nostracle's statement, stores what they decide and
//! collects the proof. Everything takes the time as a parameter and returns the messages to
//! send; `intent::PeerCalls` sends them.
//!
//! Part C3c (3.6): a Nostracle that was away for longer than `MAX_AWAY_SECS` may have missed
//! rounds. For each coin it first reads what its peers decided (`Rounds::catch_up`); until then it
//! signs, promises, locks and decides nothing on it.

use crate::blind;
use crate::dispute::{self, DisputeRequest};
use crate::intent::peers_of;
use crate::peer_api::{CoinView, Envelope, CLOCK_SKEW_SECS, DELTA_SECS};
use crate::price::Fiat;
use crate::round::{
    self, earliest_start, Action, OutcomeMsg, Reason, Round, RoundKey, RoundOutcome, Statement,
    KIND_FORWARD, KIND_OUTCOME, KIND_STATE, ROUND2_SECS, ROUND_PATH, TICK_SECS,
};
use crate::storage::{FileStorage, SlotEvidence, StoredRound};
use anyhow::{anyhow, ensure, Context, Result};
use kormir::bitcoin::secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Rounds of one coin that one Nostracle may have running here, as long as it alone shows them.
pub const MAX_STARTED_PER_COIN: usize = 4;

/// A shorter absence is part of Δ: the peers send their messages again until Δ passed, and this
/// Nostracle goes on with its stored rounds and sends its own messages again.
/// What is left of Δ is for an attempt that just failed (`peer_api::ATTEMPT_SECS`), the pause
/// after it, and the next one.
pub const MAX_AWAY_SECS: u64 = 30;
/// Every round that started before this Nostracle was back has ended this long after.
pub const SETTLE_SECS: u64 = ROUND2_SECS + TICK_SECS + DELTA_SECS + 2 * CLOCK_SKEW_SECS;

/// A message for these peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    pub peers: Vec<String>,
    pub env: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Running {
    round: Round,
    /// What this Nostracle sent in it, to send again after a restart.
    sent: Vec<Outgoing>,
    /// Decided, but not stored yet: tried again at every tick. Until then nothing is signed.
    decided: Option<RoundOutcome>,
    /// Storing it failed, and the log says so.
    #[serde(skip)]
    stuck: bool,
    /// Peers' words on the outcome that came before this Nostracle decided.
    words: Vec<Envelope>,
}

/// The running rounds. Cheap to clone: clones share them.
#[derive(Clone, Default)]
pub struct Rounds {
    running: Arc<Mutex<BTreeMap<RoundKey, Running>>>,
    /// When this Nostracle was last up and reachable. `None`: not watched (`restore`).
    alive: Arc<Mutex<Option<u64>>>,
    /// Messages that wait until the rounds they belong to are stored.
    held: Arc<Mutex<Vec<Outgoing>>>,
}

/// Whether this Nostracle, last up at `last`, was away for too long at `now`. A clock that was
/// set back says nothing about the time in between either.
fn was_away(last: u64, now: u64) -> bool {
    now > last.saturating_add(MAX_AWAY_SECS) || now.saturating_add(CLOCK_SKEW_SECS) < last
}

/// Who runs the rounds: this Nostracle's key and storage.
#[derive(Clone)]
pub struct Me {
    pub secret: SecretKey,
    pub own_hex: String,
    pub storage: FileStorage,
}

pub fn key_of(manifest: &DisputeRequest, slot: u64, reason: Reason) -> RoundKey {
    RoundKey {
        outpoint: manifest.vtxo_outpoint.trim().to_lowercase(),
        manifest_hash_hex: hex::encode(dispute::compute_manifest_hash_v6_fields(manifest)),
        slot,
        reason,
    }
}

/// The reason a round on `slot` may start for at `now`, if any. `unpriceable` as soon as its time
/// has come: it fences a slot without a `Cert_2` too, and always settles the slot for good.
pub fn reason_for(
    storage: &FileStorage,
    manifest: &DisputeRequest,
    slot: u64,
    now: u64,
) -> Option<Reason> {
    [Reason::Unpriceable, Reason::SubQuorum]
        .into_iter()
        .find(|r| {
            now >= earliest_start(manifest, slot, *r)
                && !decided(storage, &key_of(manifest, slot, *r))
        })
}

/// What this Nostracle knows of `slot` from its own storage.
pub fn own_statement(storage: &FileStorage, manifest: &DisputeRequest, slot: u64) -> Statement {
    let outpoint = &manifest.vtxo_outpoint;
    let mut known = storage.evidence_for(outpoint, slot);
    let prefix = format!("8882|{slot}|");
    known.add(&SlotEvidence {
        lock_records: storage
            .coin_records(outpoint)
            .map(|c| c.records)
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect(),
        slot_attestations: storage
            .get_frozen_slot(&blind::frozen_slot_key(
                &manifest.currency,
                slot,
                &manifest.oracle_pubkeys_hex,
                manifest.oracle_quorum_threshold,
            ))
            .unwrap_or_default(),
    });
    if let Some(fiat) = Fiat::from_code(manifest.currency.trim()) {
        known.add(&SlotEvidence {
            lock_records: vec![],
            slot_attestations: blind::own_slot_proof(storage, fiat, slot)
                .into_iter()
                .collect(),
        });
    }
    let committed_for = match storage.commitment(outpoint) {
        Some((c, r)) if c == slot => Some(r),
        _ => storage
            .get_dispute_lock(outpoint)
            .and_then(|_| storage.get_exit_lock(outpoint))
            .filter(|l| l.target_slot_epoch == slot)
            .map(|l| l.requester_pubkey_hex),
    };
    Statement {
        lock_records: known.lock_records,
        slot_attestations: known.slot_attestations,
        committed_for,
    }
}

impl Rounds {
    /// This Nostracle's message in the round that runs on `slot` of `outpoint`, if one does.
    /// While it runs, nothing is promised or signed for the slot.
    pub fn running(&self, outpoint: &str, slot: u64) -> Option<Envelope> {
        let outpoint = outpoint.trim().to_lowercase();
        self.running
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k.slot == slot && k.outpoint == outpoint)
            .map(|(_, r)| r.round.own_message().clone())
    }

    /// Start a round, with `extra` evidence besides what is stored. Does nothing when it runs.
    pub fn begin(
        &self,
        me: &Me,
        manifest: &DisputeRequest,
        slot: u64,
        reason: Reason,
        extra: &SlotEvidence,
        now: u64,
    ) -> Result<Vec<Outgoing>> {
        let key = key_of(manifest, slot, reason);
        ensure!(
            !decided(&me.storage, &key),
            "the Nostracles decided on slot {slot} before"
        );
        let mut running = self.running.lock().unwrap();
        if running.contains_key(&key) {
            return Ok(vec![]);
        }
        let mut statement = own_statement(&me.storage, manifest, slot);
        statement
            .lock_records
            .extend(extra.lock_records.iter().cloned());
        statement
            .slot_attestations
            .extend(extra.slot_attestations.iter().cloned());
        let (round, actions) = Round::start(
            &me.secret,
            &me.own_hex,
            manifest,
            slot,
            reason,
            statement,
            now,
        )?;
        log::info!(
            "started round {reason:?} on slot {slot} of {}",
            key.outpoint
        );
        enter(&mut running, me, round, actions)
    }

    /// The terms in `env` when they name a coin this Nostracle does not know: the caller checks
    /// that coin before it calls `receive`, so nobody can fill this Nostracle with made-up coins.
    pub fn unknown_coin(&self, me: &Me, env: &Envelope) -> Result<Option<DisputeRequest>> {
        if env.kind != KIND_STATE {
            return Ok(None);
        }
        let key = peek(env)?;
        if self.running.lock().unwrap().contains_key(&key) {
            return Ok(None);
        }
        let (signer, msg) = round::open_state(env)?;
        match crate::intent::known_manifest_hash(&me.storage, &key.outpoint) {
            Some(h) => {
                ensure!(
                    h == key.manifest_hash_hex,
                    "another contract than the one locked here"
                );
                Ok(None)
            }
            None => {
                // before anything is looked up for it: anyone can sign terms with keys of its own
                ensure!(
                    msg.manifest
                        .oracle_pubkeys_hex
                        .iter()
                        .any(|p| p.trim().eq_ignore_ascii_case(&me.own_hex)),
                    "this Nostracle is not in the coin's quorum"
                );
                round::check_start(&signer, &msg)?;
                Ok(Some(msg.manifest))
            }
        }
    }

    /// Take in a peer's round message: join its round, or hand it to the round it belongs to.
    pub fn receive(&self, me: &Me, env: &Envelope, now: u64) -> Result<Vec<Outgoing>> {
        let key = peek(env)?;
        let mut running = self.running.lock().unwrap();
        if env.kind == KIND_OUTCOME {
            take_word(&mut running, me, &key, env)?;
            return Ok(vec![]);
        }
        if let Some(r) = running.get_mut(&key) {
            ensure!(r.decided.is_none(), "the round is over");
            let before = r.clone();
            let actions = r.round.receive(&me.secret, &me.own_hex, env, now)?;
            let out = outgoing(me, &r.round, actions);
            r.sent.extend(out.iter().cloned());
            // the peer sends it again when it could not be stored
            save_or_undo(&mut running, me, &key, before)?;
            return Ok(out);
        }
        ensure!(env.kind == KIND_STATE, "no such round runs here");
        ensure!(!decided(&me.storage, &key), "the round is over");
        let (round, actions) = Round::join(
            &me.secret,
            &me.own_hex,
            env,
            |k, m| own_statement(&me.storage, m, k.slot),
            now,
        )?;
        // Only for rounds that no other Nostracle joined: what one honest Nostracle runs, the
        // other must run too.
        let initiator = &round.started().initiator;
        if env.signer.eq_ignore_ascii_case(initiator) {
            let theirs = running
                .iter()
                .filter(|(k, r)| {
                    k.outpoint == key.outpoint && r.round.started().initiator == *initiator
                })
                .count();
            ensure!(
                theirs < MAX_STARTED_PER_COIN,
                "{initiator} runs too many rounds on this coin"
            );
        }
        log::info!(
            "joined round {:?} on slot {} of {}",
            key.reason,
            key.slot,
            key.outpoint
        );
        enter(&mut running, me, round, actions)
    }

    /// Move every round on. Call it at least every `round::TICK_SECS`. It returns no message
    /// before the rounds are stored; when that fails, the next call tries again.
    pub fn tick(&self, me: &Me, now: u64) -> Vec<Outgoing> {
        let mut held = self.held.lock().unwrap();
        let out = &mut *held;
        let mut running = self.running.lock().unwrap();
        let mut over = vec![];
        let mut changed = false;
        for (key, r) in running.iter_mut() {
            if r.decided.is_none() {
                match r.round.tick(&me.secret, now) {
                    Ok(actions) => {
                        for a in &actions {
                            if let Action::Decided(o) = a {
                                log::info!(
                                    "round {:?} on slot {} of {}: {o:?}",
                                    key.reason,
                                    key.slot,
                                    key.outpoint
                                );
                                r.decided = Some(o.clone());
                            }
                        }
                        let more = outgoing(me, &r.round, actions);
                        changed |= !more.is_empty() || r.decided.is_some();
                        r.sent.extend(more.iter().cloned());
                        out.extend(more);
                    }
                    Err(e) => log::error!("round on {}: {e:#}", key.outpoint),
                }
            }
            let Some(outcome) = &r.decided else { continue };
            // What the peers decided while this Nostracle was away comes first (`catch_up`).
            if !self.is_current(me, r.round.manifest(), now) {
                continue;
            }
            match store(me, key, r, outcome, now) {
                Ok(env) => {
                    out.push(Outgoing {
                        peers: peers_of(r.round.manifest(), &me.own_hex),
                        env,
                    });
                    over.push(key.clone());
                }
                // fails closed: the round stays, so the slot is neither promised nor signed
                Err(e) => {
                    if !r.stuck {
                        log::error!(
                            "cannot carry out the round on slot {} of {}: {e:#}",
                            key.slot,
                            key.outpoint
                        );
                    }
                    r.stuck = true;
                }
            }
        }
        for k in over {
            running.remove(&k);
        }
        if changed || !out.is_empty() {
            // a restart then repeats this tick
            if let Err(e) = save(&running, me) {
                log::error!("store the running rounds: {e:#}");
                return vec![];
            }
        }
        std::mem::take(out)
    }

    /// At start, before anything is answered or signed: go on with the stored rounds, or drop
    /// them when this Nostracle was away for too long. Returns the messages to send again.
    ///
    /// Starting is not being back: only `alive` says that, once the peers can reach this
    /// Nostracle. Until then the absence goes on, also over several restarts
    /// (Antigravity's review of PR 46).
    pub fn restore(&self, me: &Me, now: u64) -> Result<Vec<Outgoing>> {
        let mut out = vec![];
        {
            let mut running = self.running.lock().unwrap();
            for r in me.storage.running_rounds() {
                out.extend(r.sent.iter().cloned());
                running.insert(r.round.key().clone(), r);
            }
        }
        let last = me.storage.last_alive().unwrap_or(now);
        *self.alive.lock().unwrap() = Some(last);
        if was_away(last, now) {
            self.away(me, last, now)?;
            out.clear();
        }
        Ok(out)
    }

    /// This Nostracle was up, and its peers could reach it, at `at`. Returns whether it was away
    /// before for too long: then its running rounds are dropped, as it may have missed messages.
    pub fn alive(&self, me: &Me, at: u64, now: u64) -> Result<bool> {
        let last = *self.alive.lock().unwrap();
        // at `now`, not at `at`: the peers could not reach it while it was still trying
        let away = last.filter(|l| was_away(*l, now));
        if let Some(l) = away {
            self.away(me, l, now)?;
        }
        me.storage.note_alive(at)?;
        *self.alive.lock().unwrap() = Some(at);
        Ok(away.is_some())
    }

    /// Note an absence since `last`, and drop the rounds that were not decided.
    fn away(&self, me: &Me, last: u64, now: u64) -> Result<()> {
        log::warn!("away from {last} to {now}: catching up on every coin first");
        me.storage.note_outage(last.min(now), last.max(now), now)?;
        // Messages of rounds that are dropped go too. Not its word on a decided round: that is
        // stored, and the peers can use it (Antigravity's reviews of PR 46 and 47).
        let mut held = self.held.lock().unwrap();
        held.retain(|m| m.env.kind == KIND_OUTCOME);
        drop(held);
        let mut running = self.running.lock().unwrap();
        running.retain(|_, r| r.decided.is_some());
        save(&running, me)
    }

    /// Whether this Nostracle knows what its peers decided on the coin, so it may sign, promise,
    /// lock and decide. Not while it is away (unreachable), nor before it caught up.
    pub fn is_current(&self, me: &Me, manifest: &DisputeRequest, now: u64) -> bool {
        let here = self.alive.lock().unwrap().is_none_or(|l| !was_away(l, now));
        here && me
            .storage
            .is_caught_up(&manifest.vtxo_outpoint, manifest.opened_at)
    }

    /// The coins with a decided round that is carried out only after catching up.
    pub fn waiting(&self, me: &Me, now: u64) -> Vec<DisputeRequest> {
        self.running
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.decided.is_some() && !self.is_current(me, r.round.manifest(), now))
            .map(|r| r.round.manifest().clone())
            .collect()
    }

    /// Take over what the peers decided on a coin while this Nostracle was away, from their coin
    /// views: of both, or of one when the other did not answer within Δ.
    ///
    /// - The words of two Nostracles prove an outcome, also one word from each view.
    /// - A fence that one peer claims alone: an honest one is telling the truth, a malicious one
    ///   may not. The slot is never signed or promised (`FileStorage::doubt_slot`), until a round
    ///   with the peers fences it here too. If that round keeps the slot, both claims cannot be
    ///   told apart, and it stays so. It counts only for a round that can have started before
    ///   this Nostracle was back, and not against a round it took part in itself.
    /// - A kept slot shows its `Cert_2`: that evidence counts for itself, as in a `sign-intent`.
    pub fn catch_up(
        &self,
        me: &Me,
        manifest: &DisputeRequest,
        views: &[(String, CoinView)],
        now: u64,
    ) -> Result<Vec<Outgoing>> {
        ensure!(!views.is_empty(), "no peer answered");
        let outages = me.storage.outages();
        let back = outages.last().map_or(0, |(_, to)| *to);
        // It was decided after this Nostracle was last there, and can have started before it was
        // back. The peer picks the time in its word, but not when a round may start.
        let missed = |key: &RoundKey, word: &Envelope| {
            let starts = earliest_start(manifest, key.slot, key.reason);
            outages.iter().any(|(from, to)| {
                word.served_at.saturating_add(CLOCK_SKEW_SECS) >= *from
                    && starts <= to.saturating_add(CLOCK_SKEW_SECS)
            })
        };
        let peers = peers_of(manifest, &me.own_hex);
        let outpoint = manifest.vtxo_outpoint.trim().to_lowercase();
        let mut found: Vec<StoredRound> = vec![];
        for r in views.iter().flat_map(|(_, v)| &v.rounds) {
            let step = manifest.slot_interval_secs;
            if r.key != key_of(manifest, r.key.slot, r.key.reason)
                || step == 0
                || !r.key.slot.is_multiple_of(step)
                || r.key.slot < manifest.opened_at
                // such a round never fences
                || (r.key.reason == Reason::Requester && r.outcome == RoundOutcome::Fence)
            {
                continue;
            }
            let at = match found
                .iter()
                .position(|f| f.key == r.key && f.outcome == r.outcome)
            {
                Some(i) => i,
                None => {
                    found.push(StoredRound {
                        proof: vec![],
                        ..r.clone()
                    });
                    found.len() - 1
                }
            };
            for w in &r.proof {
                let Ok((signer, msg)) = w.open_any_age::<OutcomeMsg>(KIND_OUTCOME, ROUND_PATH)
                else {
                    continue;
                };
                let known = &mut found[at].proof;
                if peers.contains(&signer)
                    && msg.key == r.key
                    && msg.outcome == r.outcome
                    && !known.iter().any(|k| k.signer.eq_ignore_ascii_case(&signer))
                {
                    known.push(w.clone());
                }
            }
        }
        let shown = |slot: u64| {
            let mut all = SlotEvidence::default();
            for (_, v) in views {
                if let Some(e) = v.evidence.get(&slot) {
                    all.add(e);
                }
            }
            round::checked_evidence(manifest, slot, &all)
        };
        let mut out = vec![];
        let mut doubts = vec![];
        let mut running = self.running.lock().unwrap();
        me.storage.keep_terms(&outpoint, manifest)?;
        // what is proven first, then fences, then the rest
        found.sort_by_key(|f| (f.proof.len() < 2, f.outcome != RoundOutcome::Fence));
        for f in found {
            let slot = f.key.slot;
            let own = me
                .storage
                .rounds_for(&outpoint)
                .into_iter()
                .find(|r| r.key == f.key);
            if own.as_ref().is_some_and(|o| o.outcome == f.outcome) {
                for w in &f.proof {
                    me.storage.add_round_proof(&f.key, w.clone())?;
                }
                continue;
            }
            if f.proof.len() >= 2 && own.is_none() {
                let (evidence, _) = shown(slot);
                match me.storage.adopt_round(&f.key, &f.outcome, &evidence) {
                    Ok(()) => {
                        log::info!("caught up: {:?} on slot {slot} of {outpoint}", f.outcome);
                        for w in &f.proof {
                            me.storage.add_round_proof(&f.key, w.clone())?;
                        }
                        running.remove(&f.key);
                        // its own word too, so a peer that has one word gets its proof
                        let word = round::sign_outcome(&me.secret, &f.key, &f.outcome, now)?;
                        me.storage.add_round_proof(&f.key, word.clone())?;
                        out.push(Outgoing {
                            peers: peers.clone(),
                            env: word,
                        });
                        continue;
                    }
                    Err(e) => log::error!("cannot take over a round on {outpoint}: {e:#}"),
                }
            }
            let Some(word) = f.proof.first() else {
                continue;
            };
            // This Nostracle took part in it, or in a round that kept the slot with its prices,
            // after which no round fences it.
            let took_part = own.is_some()
                || me.storage.kept_with_prices(&outpoint, slot)
                || running.get(&f.key).is_some_and(|r| {
                    let start = r.round.started().started_at;
                    r.decided.is_some() && start > back.saturating_add(CLOCK_SKEW_SECS)
                });
            if f.proof.len() < 2 && (took_part || !missed(&f.key, word)) {
                log::warn!(
                    "{} claims a round on slot {slot} of {outpoint} that this Nostracle did not miss",
                    word.signer
                );
                continue;
            }
            match &f.outcome {
                RoundOutcome::Fence => {
                    if !me.storage.is_fenced(&outpoint, slot) {
                        log::warn!(
                            "{} alone says slot {slot} of {outpoint} is fenced",
                            word.signer
                        );
                        doubts.push(f.clone());
                    }
                }
                RoundOutcome::Keep { requester, priced } => {
                    let (evidence, certified) = shown(slot);
                    if !certified.contains(requester) {
                        continue; // an honest Nostracle shows why it kept the slot
                    }
                    me.storage.add_evidence(&outpoint, slot, &evidence)?;
                    let backed = round::evidence_backs(manifest, slot, requester, &evidence);
                    if backed || f.key.reason != Reason::Unpriceable {
                        // decided here without that evidence: not carried out, it can run again
                        running.remove(&f.key);
                    }
                    let doubted = me.storage.doubt_on(&outpoint, slot).is_some()
                        || doubts.iter().any(|d| d.key.slot == slot);
                    if *priced && !doubted && backed {
                        if let Err(e) = me
                            .storage
                            .commit_slot_on(&outpoint, slot, requester, &evidence)
                        {
                            log::warn!("slot {slot} of {outpoint}, kept by a peer: {e:#}");
                        }
                    }
                }
            }
        }
        me.storage.doubt_slots(&outpoint, doubts)?;
        save(&running, me)?;
        me.storage.note_caught_up(&outpoint)?;
        Ok(out)
    }
}

fn save(running: &BTreeMap<RoundKey, Running>, me: &Me) -> Result<()> {
    me.storage
        .save_running_rounds(running.values().cloned().collect())
        .context(NotStored)
}

/// The message was fine, but could not be stored: the peer has to send it again.
#[derive(Debug)]
pub struct NotStored;

impl std::fmt::Display for NotStored {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the rounds could not be stored")
    }
}

/// `save` after a change to the round `key`, which was `before`.
fn save_or_undo(
    running: &mut BTreeMap<RoundKey, Running>,
    me: &Me,
    key: &RoundKey,
    before: Running,
) -> Result<()> {
    save(running, me).inspect_err(|_| {
        running.insert(key.clone(), before);
    })
}

fn enter(
    running: &mut BTreeMap<RoundKey, Running>,
    me: &Me,
    round: Round,
    actions: Vec<Action>,
) -> Result<Vec<Outgoing>> {
    let out = outgoing(me, &round, actions);
    let key = round.key().clone();
    running.insert(
        key.clone(),
        Running {
            round,
            sent: out.clone(),
            decided: None,
            stuck: false,
            words: vec![],
        },
    );
    // stored before anything is sent: a restart must not forget what it told its peers
    if let Err(e) = save(running, me) {
        running.remove(&key);
        return Err(e);
    }
    Ok(out)
}

fn outgoing(me: &Me, round: &Round, actions: Vec<Action>) -> Vec<Outgoing> {
    let peers = peers_of(round.manifest(), &me.own_hex);
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::Send(env) => Some(Outgoing {
                peers: peers.clone(),
                env,
            }),
            Action::Decided(_) => None,
        })
        .collect()
}

fn decided(storage: &FileStorage, key: &RoundKey) -> bool {
    storage
        .rounds_for(&key.outpoint)
        .iter()
        .any(|r| r.key == *key)
}

/// Carry out `outcome` and sign this Nostracle's word on it.
fn store(
    me: &Me,
    key: &RoundKey,
    r: &Running,
    outcome: &RoundOutcome,
    now: u64,
) -> Result<Envelope> {
    let manifest = r.round.manifest();
    me.storage.keep_terms(&key.outpoint, manifest)?;
    me.storage.apply_round(key, outcome, r.round.evidence())?;
    let word = round::sign_outcome(&me.secret, key, outcome, now)?;
    me.storage.add_round_proof(key, word.clone())?;
    for w in &r.words {
        if let Err(e) = add_word(me, manifest, key, outcome, w) {
            log::warn!("word of {} on a round: {e:#}", w.signer);
        }
    }
    Ok(word)
}

fn add_word(
    me: &Me,
    manifest: &DisputeRequest,
    key: &RoundKey,
    outcome: &RoundOutcome,
    word: &Envelope,
) -> Result<()> {
    let (signer, msg): (String, OutcomeMsg) = word.open_any_age(KIND_OUTCOME, ROUND_PATH)?;
    ensure!(
        peers_of(manifest, &me.own_hex).contains(&signer),
        "not from the coin's quorum"
    );
    ensure!(
        msg.key == *key && msg.outcome == *outcome,
        "another outcome than decided here"
    );
    me.storage.add_round_proof(key, word.clone())
}

fn take_word(
    running: &mut BTreeMap<RoundKey, Running>,
    me: &Me,
    key: &RoundKey,
    word: &Envelope,
) -> Result<()> {
    if let Some(r) = running.get_mut(key) {
        let (signer, _): (String, OutcomeMsg) = word.open_any_age(KIND_OUTCOME, ROUND_PATH)?;
        ensure!(
            peers_of(r.round.manifest(), &me.own_hex).contains(&signer),
            "not from the coin's quorum"
        );
        let before = r.clone();
        // the last word of each peer
        r.words.retain(|w| !w.signer.eq_ignore_ascii_case(&signer));
        r.words.push(word.clone());
        return save_or_undo(running, me, key, before);
    }
    let stored = me
        .storage
        .rounds_for(&key.outpoint)
        .into_iter()
        .find(|r| r.key == *key)
        .context("no such round was decided here")?;
    let terms = me
        .storage
        .coin_records(&key.outpoint)
        .context("the coin's terms are missing")?
        .manifest;
    add_word(me, &terms, key, &stored.outcome, word)
}

/// The round `env` names; its signature is checked later.
fn peek(env: &Envelope) -> Result<RoundKey> {
    #[derive(Deserialize)]
    struct Named {
        key: RoundKey,
    }
    ensure!(
        [KIND_STATE, KIND_FORWARD, KIND_OUTCOME].contains(&env.kind.as_str()),
        "not a round message"
    );
    let named: Named =
        serde_json::from_str(&env.payload_json).map_err(|e| anyhow!("not a round message: {e}"))?;
    Ok(named.key)
}

/// The fences of `slot` that rounds decided, with a proof by two Nostracles.
pub fn proven_fences(
    storage: &FileStorage,
    manifest: &DisputeRequest,
    slot: u64,
) -> Vec<StoredRound> {
    storage
        .rounds_for(&manifest.vtxo_outpoint)
        .into_iter()
        .filter(|r| shows_fence(manifest, slot, r))
        .collect()
}

/// Whether `r` proves that the Nostracles fenced `slot` of the coin of `manifest`.
pub fn shows_fence(manifest: &DisputeRequest, slot: u64, r: &StoredRound) -> bool {
    r.key.slot == slot
        && r.outcome == RoundOutcome::Fence
        && round::outcome_proven(manifest, &r.key, &r.outcome, &r.proof)
}

/// Take over a fence that `r` proves. The round decided without this Nostracle.
pub fn adopt_fence(me: &Me, manifest: &DisputeRequest, r: &StoredRound) -> Result<()> {
    ensure!(
        shows_fence(manifest, r.key.slot, r),
        "no proof of the fence"
    );
    me.storage.keep_terms(&r.key.outpoint, manifest)?;
    me.storage
        .adopt_round(&r.key, &r.outcome, &SlotEvidence::default())?;
    for w in &r.proof {
        me.storage.add_round_proof(&r.key, w.clone())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blind::tests::{make_slot_proof, make_v6_exit_request, sk, xhex};
    use crate::blind::{
        evaluate_and_lock_exit_request, evaluate_and_lock_exit_request_with_peer_state,
        manifest_view, test_lock_record, ExitRequest, PeerSlot, SlotState,
        REQUESTER_REPLACE_AFTER_SECS,
    };
    use crate::intent::{
        answer_intent, decide, Commitment, IntentAnswer, IntentStatus, Outcome, SignIntent,
    };
    use crate::peer_api::DELTA_SECS;
    use nostr_sdk::JsonUtil;

    const OPENED: u64 = 1_795_000_200;
    // after the term both parties may ask for the exit
    const ENDS: u64 = OPENED + 600;
    const SLOT: u64 = OPENED + 43_200;

    struct Node {
        me: Me,
        rounds: Rounds,
    }

    impl Node {
        fn new(dir: &std::path::Path, n: u8) -> Self {
            std::fs::create_dir_all(dir).unwrap();
            let path = dir.join(format!("{n}.json"));
            Self {
                me: Me {
                    secret: sk(n),
                    own_hex: xhex(n),
                    storage: FileStorage::open(path).unwrap(),
                },
                rounds: Rounds::default(),
            }
        }

        /// Lock `req` and keep the own record of it, as `Service` does.
        fn lock(&self, n: u8, req: &ExitRequest) {
            let st = &self.me.storage;
            let at = req.target_slot_epoch - 60;
            evaluate_and_lock_exit_request(&sk(n), req, at, None, st).unwrap();
            let key = format!(
                "8882|{}|{}",
                req.target_slot_epoch,
                req.requester_pubkey_hex.trim().to_lowercase()
            );
            st.keep_coin_record(
                &req.vtxo_outpoint,
                &manifest_view(req),
                &key,
                &test_lock_record(req, n),
            )
            .unwrap();
        }
    }

    fn request(requester: u8, slot: u64) -> ExitRequest {
        make_v6_exit_request("short", "EUR", requester, OPENED, ENDS, slot).0
    }

    async fn prices(slot: u64) -> Vec<blind::SlotAttestationProof> {
        let mut out = vec![];
        for (n, p) in [(0x21, 60_000), (0x22, 60_100), (0x23, 59_900)] {
            out.push(make_slot_proof(n, Fiat::Eur, slot, p).await);
        }
        out
    }

    /// Deliver `first` and everything that follows from it to the nodes that are up, from `at`
    /// until no round runs. The third Nostracle is silent.
    fn run(nodes: &[Node], first: Vec<Outgoing>, at: u64) -> u64 {
        let mut queue = first;
        let mut t = at;
        while !queue.is_empty()
            || nodes
                .iter()
                .any(|n| !n.rounds.running.lock().unwrap().is_empty())
        {
            for o in std::mem::take(&mut queue) {
                for n in nodes.iter().filter(|n| o.peers.contains(&n.me.own_hex)) {
                    if let Ok(more) = n.rounds.receive(&n.me, &o.env, t) {
                        queue.extend(more);
                    }
                }
            }
            t += 2;
            for n in nodes {
                queue.extend(n.rounds.tick(&n.me, t));
            }
            assert!(t < at + 600, "the round does not end");
        }
        t
    }

    fn intent(req: &ExitRequest, from: u8, prices: &[blind::SlotAttestationProof]) -> SignIntent {
        let mut manifest = manifest_view(req);
        manifest.lock_records = vec![test_lock_record(req, from), test_lock_record(req, 0x23)];
        manifest.slot_attestations = prices.to_vec();
        SignIntent {
            manifest,
            slot: req.target_slot_epoch,
            requester: req.requester_pubkey_hex.trim().to_lowercase(),
            created_at: req.target_slot_epoch + 120,
        }
    }

    #[tokio::test]
    async fn a_slot_is_left_only_after_a_round_fenced_it() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (n1, n2) = (&nodes[0], &nodes[1]);
        let req = request(0x33, SLOT);
        n1.lock(0x21, &req); // alone: the request reached one Nostracle only
        let view = manifest_view(&req);
        let out = &req.vtxo_outpoint;

        let early = SLOT + 600;
        assert_eq!(reason_for(&n1.me.storage, &view, SLOT, early), None);
        let t = SLOT + 700;
        assert_eq!(
            reason_for(&n1.me.storage, &view, SLOT, t),
            Some(Reason::SubQuorum)
        );
        let none = SlotEvidence::default();
        let first = n1
            .rounds
            .begin(&n1.me, &view, SLOT, Reason::SubQuorum, &none, t)
            .unwrap();
        assert!(!first.is_empty());
        // once: a second request does not start it again
        let again = n1
            .rounds
            .begin(&n1.me, &view, SLOT, Reason::SubQuorum, &none, t + 1)
            .unwrap();
        assert!(again.is_empty());

        // N2 does not know the coin: its terms are handed out to be checked first
        let unknown = n2.rounds.unknown_coin(&n2.me, &first[0].env).unwrap();
        assert_eq!(unknown.unwrap().vtxo_outpoint, view.vtxo_outpoint);

        // While the round runs, N1 promises nothing for the slot, and shows the round.
        let proofs = prices(SLOT).await;
        let ask = intent(&req, 0x22, &proofs);
        let a = answer_intent(&n1.me.storage, &n1.rounds, &ask, &xhex(0x22), &xhex(0x21));
        assert_eq!(a.status, IntentStatus::InRound, "{}", a.reason);
        assert!(a.round.is_some());
        assert!(!n1.me.storage.is_committed(out, SLOT));

        let end = run(&nodes, first, t);
        for n in &nodes {
            let st = &n.me.storage;
            assert!(st.is_fenced(out, SLOT));
            // both words: anyone can check the fence
            assert_eq!(proven_fences(st, &view, SLOT).len(), 1);
            assert_eq!(reason_for(st, &view, SLOT, end), None);
            // N2 now knows too who asked for the slot, so it keeps the requester's 2 hours
            let seen = st.evidence_for(out, SLOT).lock_records;
            let who = seen
                .iter()
                .find_map(|r| crate::intent::peer_lock_record(&view, &xhex(0x21), r));
            assert_eq!(who, Some((SLOT, xhex(0x33))));
        }
        let a = answer_intent(&n1.me.storage, &n1.rounds, &ask, &xhex(0x22), &xhex(0x21));
        assert_eq!(a.status, IntentStatus::Fenced);
        assert_eq!(a.rounds.len(), 1);

        // A Nostracle that missed the round takes the fence over, with a proof only.
        let late = Node::new(dir.path(), 0x24);
        let mut bare = a.rounds[0].clone();
        bare.proof.truncate(1);
        assert!(adopt_fence(&late.me, &view, &bare).is_err());
        assert!(!late.me.storage.is_fenced(out, SLOT));
        adopt_fence(&late.me, &view, &a.rounds[0]).unwrap();
        assert!(late.me.storage.is_fenced(out, SLOT));
    }

    #[test]
    fn the_exit_path_waits_for_the_round() {
        let dir = tempfile::tempdir().unwrap();
        let by_round = |fenced| SlotState {
            by_round: Some(fenced),
            ..SlotState::default()
        };
        let node = Node::new(dir.path(), 0x21);
        node.lock(0x21, &request(0x33, SLOT));
        let st = &node.me.storage;
        let move_to = |requester: u8, now: u64, own: SlotState, peers: &[PeerSlot]| {
            let req = request(requester, (now / 600 + 1) * 600);
            evaluate_and_lock_exit_request_with_peer_state(
                &sk(0x21),
                &req,
                now,
                None,
                st,
                own,
                peers,
            )
        };
        let t = SLOT + 1_000;
        // what it counts itself no longer matters
        let counted = SlotState {
            prices: Some(0),
            locks: Some(1),
            ..by_round(false)
        };
        assert!(move_to(0x44, t, counted, &[]).is_err());
        // the requester itself waits for 2 hours, also after the fence
        assert!(move_to(0x33, t, by_round(true), &[]).is_err());
        let peer = |fenced| PeerSlot {
            slot: SLOT - 600,
            requester: xhex(0x33),
            state: by_round(fenced),
        };
        // nor does it pass a peer's earlier slot that no round fenced
        assert!(move_to(0x44, t, by_round(true), &[peer(false)]).is_err());
        assert!(move_to(0x44, t, by_round(true), &[peer(true)]).is_ok());
        // and it fences nothing by itself
        assert!(!st.is_fenced(&request(0x33, SLOT).vtxo_outpoint, SLOT));
        assert!(!st.is_fenced(&request(0x33, SLOT).vtxo_outpoint, SLOT - 600));
        let own = Node::new(&dir.path().join("b"), 0x21);
        own.lock(0x21, &request(0x33, SLOT));
        let later = SLOT + REQUESTER_REPLACE_AFTER_SECS;
        let req = request(0x33, (later / 600 + 1) * 600);
        evaluate_and_lock_exit_request_with_peer_state(
            &sk(0x21),
            &req,
            later,
            None,
            &own.me.storage,
            by_round(true),
            &[],
        )
        .unwrap();
    }

    /// Crossed intents leave each Nostracle committed for the other's requester. The round picks
    /// one, on both.
    #[tokio::test]
    async fn a_requester_round_settles_crossed_commitments() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (a, b) = (request(0x33, SLOT), request(0x44, SLOT));
        nodes[0].lock(0x21, &a);
        nodes[1].lock(0x22, &b);
        let proofs = prices(SLOT).await;
        let (ia, ib) = (intent(&a, 0x21, &proofs), intent(&b, 0x22, &proofs));
        for (n, other, i) in [(0, 0x22, &ib), (1, 0x21, &ia)] {
            let me = &nodes[n].me;
            let r = answer_intent(&me.storage, &nodes[n].rounds, i, &xhex(other), &me.own_hex);
            assert_eq!(r.status, IntentStatus::Ok, "{}", r.reason);
        }
        let t = SLOT + 200;
        let first = nodes[0]
            .rounds
            .begin(
                &nodes[0].me,
                &ia.manifest,
                SLOT,
                Reason::Requester,
                &SlotEvidence::of(&ia.manifest),
                t,
            )
            .unwrap();
        run(&nodes, first, t);
        let one = nodes[0].me.storage.commitment(&a.vtxo_outpoint).unwrap();
        let two = nodes[1].me.storage.commitment(&a.vtxo_outpoint).unwrap();
        assert_eq!(one, two);
        let lower = std::cmp::min(&ia.requester, &ib.requester);
        assert_eq!(one, (SLOT, lower.clone()));
        // both can now finish it (P4): each serves the `Cert_2` and the prices
        for n in &nodes {
            let e = n.me.storage.evidence_for(&a.vtxo_outpoint, SLOT);
            assert!(round::evidence_backs(&ia.manifest, SLOT, lower, &e));
        }
    }

    /// N2 promised a later slot while N1 was silent. The round keeps the earlier slot, which has
    /// a `Cert_2` and prices, and N2 gives up the promise it did not sign.
    #[tokio::test]
    async fn a_kept_earlier_slot_takes_over_an_unsigned_commitment() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (early, late) = (request(0x33, SLOT), request(0x33, SLOT + 600));
        nodes[0].lock(0x21, &early);
        nodes[1].lock(0x22, &late);
        let out = &early.vtxo_outpoint;
        nodes[1]
            .me
            .storage
            .commit_slot(out, SLOT + 600, &xhex(0x33))
            .unwrap();
        // one slot at a time
        assert!(nodes[1]
            .me
            .storage
            .commit_slot(out, SLOT, &xhex(0x33))
            .is_err());
        let i = intent(&early, 0x21, &prices(SLOT).await);
        let t = SLOT + 700;
        let first = nodes[0]
            .rounds
            .begin(
                &nodes[0].me,
                &i.manifest,
                SLOT,
                Reason::SubQuorum,
                &SlotEvidence::of(&i.manifest),
                t,
            )
            .unwrap();
        run(&nodes, first, t);
        for n in &nodes {
            let c = n.me.storage.commitment(out);
            assert_eq!(c, Some((SLOT, xhex(0x33))));
            assert!(!n.me.storage.is_fenced(out, SLOT));
        }
    }

    /// The answer N3 gives to `ask` when it claims to be committed to `to`.
    fn claim(ask: &SignIntent, to: &SignIntent) -> Vec<(String, IntentAnswer)> {
        let mut a = IntentAnswer::to_test(ask, IntentStatus::Conflict);
        a.conflict = Some(Commitment {
            slot: to.slot,
            requester: to.requester.clone(),
            evidence: SlotEvidence::of(&to.manifest),
        });
        vec![(xhex(0x23), a)]
    }

    /// N1 holds a later slot and promised N2 the earlier one, which N2 may have signed. A round
    /// that keeps the later slot must not make N1 break that promise, and it still ends.
    #[tokio::test]
    async fn a_kept_later_slot_never_takes_over_a_promise() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (early, late) = (request(0x33, SLOT), request(0x33, SLOT + 600));
        nodes[0].lock(0x21, &late);
        nodes[1].lock(0x22, &early);
        let out = &early.vtxo_outpoint;
        let st = &nodes[0].me.storage;
        let ask = intent(&early, 0x22, &prices(SLOT).await);
        let a = answer_intent(st, &nodes[0].rounds, &ask, &xhex(0x22), &xhex(0x21));
        assert_eq!(a.status, IntentStatus::Ok, "{}", a.reason);
        let st2 = &nodes[1].me.storage;
        st2.commit_slot(out, SLOT, &xhex(0x33)).unwrap();

        let later = intent(&late, 0x21, &prices(SLOT + 600).await);
        let shown = SlotEvidence::of(&later.manifest);
        let t = SLOT + 1_300;
        let first = nodes[0]
            .rounds
            .begin(
                &nodes[0].me,
                &later.manifest,
                SLOT + 600,
                Reason::SubQuorum,
                &shown,
                t,
            )
            .unwrap();
        run(&nodes, first, t); // also checks that it ends
        for n in &nodes {
            let st = &n.me.storage;
            assert!(st.kept_with_prices(out, SLOT + 600));
            assert_eq!(st.commitment(out), Some((SLOT, xhex(0x33))));
            assert!(!st.is_fenced(out, SLOT + 600));
        }
        // N2 goes on with the slot it was promised
        let a = answer_intent(st, &nodes[0].rounds, &ask, &xhex(0x22), &xhex(0x21));
        assert_eq!(a.status, IntentStatus::Ok, "{}", a.reason);
    }

    /// N3 answers every intent with a later slot that has its evidence. Once a round kept the
    /// earlier slot, that is no reason any more.
    #[tokio::test]
    async fn a_later_slot_does_not_block_a_kept_one() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (early, late) = (request(0x33, SLOT), request(0x33, SLOT + 600));
        nodes[0].lock(0x21, &early);
        let ask = intent(&early, 0x21, &prices(SLOT).await);
        let later = intent(&late, 0x22, &prices(SLOT + 600).await);
        let st = &nodes[0].me.storage;
        let says = claim(&ask, &later);
        assert!(matches!(
            decide(&ask, &says, &[], st),
            Outcome::Conflict(c) if c.slot == SLOT + 600
        ));
        let t = SLOT + 700;
        let shown = SlotEvidence::of(&ask.manifest);
        let first = nodes[0]
            .rounds
            .begin(
                &nodes[0].me,
                &ask.manifest,
                SLOT,
                Reason::SubQuorum,
                &shown,
                t,
            )
            .unwrap();
        run(&nodes, first, t);
        assert_eq!(decide(&ask, &says, &[], st), Outcome::Sign);
        // an earlier slot still is one
        let says = claim(&later, &ask);
        let o = decide(&later, &says, &[], &nodes[1].me.storage);
        assert!(matches!(o, Outcome::Conflict(c) if c.slot == SLOT));
    }

    /// After a `requester` round, the party it did not pick is no reason either, and no other
    /// round on the slot changes the pick.
    #[tokio::test]
    async fn the_other_requester_does_not_block_the_picked_one() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (request(0x33, SLOT), request(0x44, SLOT));
        let proofs = prices(SLOT).await;
        let (ia, ib) = (intent(&a, 0x21, &proofs), intent(&b, 0x22, &proofs));
        let (lo, hi) = if ia.requester < ib.requester {
            (ia, ib)
        } else {
            (ib, ia)
        };
        let out = &a.vtxo_outpoint;
        for (i, (picked, other)) in [(&lo, &hi), (&hi, &lo)].into_iter().enumerate() {
            let st = FileStorage::open(dir.path().join(format!("{i}.json"))).unwrap();
            let mut earlier = IntentAnswer::to_test(picked, IntentStatus::Earlier);
            earlier.lock_records = vec![test_lock_record(&b, 0x23), test_lock_record(&a, 0x23)];
            earlier.lock_records.sort_by_key(|r| {
                crate::intent::peer_lock_record(&picked.manifest, &xhex(0x23), r)
                    .is_none_or(|(_, who)| who != other.requester)
            });
            let known = &other.manifest.lock_records;
            let says = [(xhex(0x23), earlier)];
            assert!(matches!(
                decide(picked, &claim(picked, other), &[], &st),
                Outcome::Conflict(_)
            ));
            if other.requester < picked.requester {
                assert!(matches!(
                    decide(picked, &says, known, &st),
                    Outcome::Earlier { slot: SLOT, .. }
                ));
            }
            let keep = |r: &SignIntent| RoundOutcome::Keep {
                requester: r.requester.clone(),
                priced: true,
            };
            let key = |reason| key_of(&picked.manifest, SLOT, reason);
            let none = SlotEvidence::default();
            st.apply_round(&key(Reason::Requester), &keep(picked), &none)
                .unwrap();
            st.apply_round(&key(Reason::SubQuorum), &keep(other), &none)
                .unwrap();
            assert_eq!(st.commitment(out), Some((SLOT, picked.requester.clone())));
            assert_eq!(
                decide(picked, &claim(picked, other), &[], &st),
                Outcome::Sign
            );
            assert_eq!(decide(picked, &says, known, &st), Outcome::Sign);
            // the one that lost is still refused
            assert!(matches!(
                decide(other, &claim(other, picked), &[], &st),
                Outcome::Conflict(_)
            ));
        }
    }

    /// Terms that anyone could sign with keys of its own lead to no lookup of their coin.
    #[test]
    fn a_stranger_cannot_make_this_nostracle_look_up_a_coin() {
        let dir = tempfile::tempdir().unwrap();
        let n1 = Node::new(dir.path(), 0x21);
        let req = request(0x33, SLOT);
        let none = SlotEvidence::default();
        let first = n1
            .rounds
            .begin(
                &n1.me,
                &manifest_view(&req),
                SLOT,
                Reason::SubQuorum,
                &none,
                SLOT + 700,
            )
            .unwrap();
        let n2 = Node::new(dir.path(), 0x22);
        assert!(n2.rounds.unknown_coin(&n2.me, &first[0].env).is_ok());
        let outside = Node::new(dir.path(), 0x24);
        assert!(outside
            .rounds
            .unknown_coin(&outside.me, &first[0].env)
            .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rounds_run_over_http() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::oracle::now();
        let slot = (now - 1_800) / 600 * 600;
        let opened = slot - 43_200;
        let req = make_v6_exit_request("short", "EUR", 0x33, opened, opened + 600, slot).0;
        let view = manifest_view(&req);
        let mut served = vec![];
        for n in [0x21u8, 0x22] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            served.push((n, Node::new(dir.path(), n), listener, url));
        }
        let urls: std::collections::HashMap<String, String> = served
            .iter()
            .map(|(n, _, _, url)| (xhex(*n), url.clone()))
            .collect();
        let http = reqwest::Client::new();
        let mut ctxs = vec![];
        for (n, node, listener, _) in served {
            let ctx = crate::intent::PeerCtx {
                http: http.clone(),
                nostr: None,
                secret: sk(n),
                own_hex: xhex(n),
                storage: node.me.storage.clone(),
                overrides: urls.clone(),
                rounds: node.rounds.clone(),
                own_url: None,
                chain: Arc::new(crate::chain::Chain::new(
                    http.clone(),
                    &["http://127.0.0.1:1".to_string()],
                    &[],
                )),
            };
            let calls = crate::intent::PeerCalls::default();
            let state = crate::peer_api::ApiState::new(node.me.storage.clone(), sk(n))
                .with_peers(ctx.clone(), calls.clone());
            tokio::spawn(
                async move { axum::serve(listener, crate::peer_api::router(state)).await },
            );
            ctxs.push((node, ctx, calls));
        }
        let (n1, ctx1, calls1) = &ctxs[0];
        let (n2, _, _) = &ctxs[1];
        n1.lock(0x21, &req);
        let url2 = &urls[&xhex(0x22)];
        let none = SlotEvidence::default();
        let first = n1
            .rounds
            .begin(&n1.me, &view, slot, Reason::SubQuorum, &none, now)
            .unwrap();

        // N2 does not know the coin and cannot look it up: "send it again", and nothing is kept
        let e = crate::intent::post_round(&http, url2, &first[0].env).await;
        assert!(e.is_err());
        assert!(n2.rounds.running(&req.vtxo_outpoint, slot).is_none());
        assert!(n2.me.storage.coin_records(&req.vtxo_outpoint).is_none());

        // With the coin known, N2 joins, and its own message comes back to N1.
        n2.me.storage.keep_terms(&req.vtxo_outpoint, &view).unwrap();
        calls1.send_rounds(ctx1, first.clone());
        for _ in 0..100 {
            if n2.rounds.running(&req.vtxo_outpoint, slot).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(n2.rounds.running(&req.vtxo_outpoint, slot).is_some());

        // no use: taken as delivered, so it is not sent again
        let mut junk = first[0].env.clone();
        junk.payload_json = "{}".into();
        let res = http
            .post(format!("{url2}{ROUND_PATH}"))
            .json(&junk)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 400);
        crate::intent::post_round(&http, url2, &junk).await.unwrap();
    }

    /// One Nostracle cannot fill another with rounds that nobody else joined.
    #[test]
    fn a_single_nostracle_runs_a_few_rounds_per_coin() {
        let dir = tempfile::tempdir().unwrap();
        let (n1, n3) = (Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x23));
        let view = manifest_view(&request(0x33, SLOT));
        let t = SLOT + 700;
        let none = SlotEvidence::default();
        let mut joined = 0;
        for k in 0..MAX_STARTED_PER_COIN as u64 + 3 {
            let out = n3
                .rounds
                .begin(&n3.me, &view, SLOT - 600 * k, Reason::SubQuorum, &none, t)
                .unwrap();
            joined += usize::from(n1.rounds.receive(&n1.me, &out[0].env, t + 1).is_ok());
        }
        assert_eq!(joined, MAX_STARTED_PER_COIN);
        // what another Nostracle started late is not joined
        let out = n3
            .rounds
            .begin(&n3.me, &view, SLOT - 12_000, Reason::SubQuorum, &none, t)
            .unwrap();
        let fresh = Node::new(&dir.path().join("f"), 0x22);
        let after = t + DELTA_SECS + 60;
        assert!(fresh.rounds.receive(&fresh.me, &out[0].env, after).is_err());
    }

    fn view(n: &Node, outpoint: &str) -> (String, CoinView) {
        let v = crate::peer_api::coin_view(&n.me.storage, outpoint);
        (n.me.own_hex.clone(), v)
    }

    /// N1 as it was at `last`, started again at `now` from its files.
    fn restart(dir: &std::path::Path, n: u8, last: u64, now: u64) -> (Node, Vec<Outgoing>) {
        let node = Node::new(dir, n);
        node.me.storage.note_alive(last).unwrap();
        let out = node.rounds.restore(&node.me, now).unwrap();
        (node, out)
    }

    fn begin(n: &Node, req: &ExitRequest, reason: Reason, t: u64) -> Vec<Outgoing> {
        let (view, none) = (manifest_view(req), SlotEvidence::default());
        let slot = req.target_slot_epoch;
        n.rounds
            .begin(&n.me, &view, slot, reason, &none, t)
            .unwrap()
    }

    #[test]
    fn a_short_restart_loses_no_round() {
        let dir = tempfile::tempdir().unwrap();
        let n1 = Node::new(dir.path(), 0x21);
        let n2 = Node::new(dir.path(), 0x22);
        let req = request(0x33, SLOT);
        n1.lock(0x21, &req);
        let t = SLOT + 700;
        assert!(!begin(&n1, &req, Reason::SubQuorum, t).is_empty()); // nothing arrives
        drop(n1);
        let back = t + MAX_AWAY_SECS;
        let (n1, again) = restart(dir.path(), 0x21, t, back);
        assert!(!again.is_empty());
        assert!(n1.rounds.running(&req.vtxo_outpoint, SLOT).is_some());
        assert!(n1.rounds.is_current(&n1.me, &manifest_view(&req), back));
        n1.rounds.alive.lock().unwrap().take(); // `run` does not note it
        let nodes = [n1, n2];
        run(&nodes, again, back);
        for n in &nodes {
            assert!(n.me.storage.is_fenced(&req.vtxo_outpoint, SLOT));
            assert!(n.me.storage.running_rounds().is_empty());
        }
    }

    /// N1 is away while N2 fences the slot, with N3 silent or not.
    fn missed_fence(dir: &std::path::Path) -> (Node, Node, ExitRequest, u64) {
        let req = request(0x33, SLOT);
        let n1 = Node::new(dir, 0x21);
        n1.lock(0x21, &req);
        drop(n1);
        let t = SLOT + 700;
        let n2 = [Node::new(dir, 0x22)];
        let first = begin(&n2[0], &req, Reason::SubQuorum, t);
        run(&n2, first, t);
        let [n2] = n2;
        assert!(n2.me.storage.is_fenced(&req.vtxo_outpoint, SLOT));
        let back = SLOT + 2_000;
        let (n1, again) = restart(dir, 0x21, SLOT + 650, back);
        assert!(again.is_empty());
        assert!(!n1.rounds.is_current(&n1.me, &manifest_view(&req), back));
        assert_eq!(n1.me.storage.coins_behind().len(), 1);
        n1.rounds.alive.lock().unwrap().take();
        (n1, n2, req, back + SETTLE_SECS + 1)
    }

    #[tokio::test]
    async fn a_fence_that_one_peer_claims_is_never_signed_and_then_settled() {
        let dir = tempfile::tempdir().unwrap();
        let (n1, n2, req, now) = missed_fence(dir.path());
        let (out, terms) = (&req.vtxo_outpoint, manifest_view(&req));
        // N3 hides the fence
        let n3 = Node::new(dir.path(), 0x23);
        let views = [view(&n2, out), view(&n3, out)];
        assert!(n1.rounds.catch_up(&n1.me, &terms, &[], now).is_err());
        assert!(!n1.rounds.is_current(&n1.me, &terms, now));
        n1.rounds.catch_up(&n1.me, &terms, &views, now).unwrap();
        assert!(n1.rounds.is_current(&n1.me, &terms, now));
        assert!(!n1.me.storage.is_fenced(out, SLOT));
        assert!(n1.me.storage.doubt_on(out, SLOT).is_some());
        // it promises nothing on the slot, and passes the claim on
        let ask = intent(&req, 0x22, &prices(SLOT).await);
        let a = answer_intent(&n1.me.storage, &n1.rounds, &ask, &xhex(0x22), &xhex(0x21));
        assert_eq!(a.status, IntentStatus::Fenced, "{}", a.reason);
        assert!(n1.me.storage.commitment(out).is_none());
        // the claim survives a restart
        let again = FileStorage::open(dir.path().join("33.json")).unwrap();
        assert!(again.doubt_on(out, SLOT).is_some());

        // Its own round fences the slot too. N2 says nothing new, so there is one more word.
        let first = begin(&n1, &req, Reason::SubQuorum, now);
        let nodes = [n1];
        run(&nodes, first, now);
        let st = &nodes[0].me.storage;
        assert!(st.is_fenced(out, SLOT));
        assert!(st.doubt_on(out, SLOT).is_none());
        let views = [view(&n2, out)];
        nodes[0]
            .rounds
            .catch_up(&nodes[0].me, &terms, &views, now + 400)
            .unwrap();
        assert_eq!(proven_fences(st, &terms, SLOT).len(), 1);
    }

    /// The claimed fence and a `Cert_2` with prices: nobody can tell who lies, so never signed.
    #[tokio::test]
    async fn a_claimed_fence_stays_in_doubt_when_the_round_keeps_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let (n1, n2, req, now) = missed_fence(dir.path());
        let (out, terms) = (&req.vtxo_outpoint, manifest_view(&req));
        n1.rounds
            .catch_up(&n1.me, &terms, &[view(&n2, out)], now)
            .unwrap();
        let shown = SlotEvidence::of(&intent(&req, 0x21, &prices(SLOT).await).manifest);
        let first = n1
            .rounds
            .begin(&n1.me, &terms, SLOT, Reason::SubQuorum, &shown, now)
            .unwrap();
        let nodes = [n1];
        run(&nodes, first, now);
        let st = &nodes[0].me.storage;
        assert!(!st.is_fenced(out, SLOT));
        assert!(st.doubt_on(out, SLOT).is_some());
    }

    #[test]
    fn two_words_prove_a_missed_round_even_against_a_promise() {
        let dir = tempfile::tempdir().unwrap();
        let (n1, n2, req, now) = missed_fence(dir.path());
        let (out, terms) = (&req.vtxo_outpoint, manifest_view(&req));
        // promised before it was away, not signed
        n1.me.storage.commit_slot(out, SLOT, &xhex(0x33)).unwrap();
        // N3 decided the same, and each view shows one word
        let n3 = Node::new(dir.path(), 0x23);
        let done = &n2.me.storage.rounds_for(out)[0];
        n3.me
            .storage
            .apply_round(&done.key, &done.outcome, &SlotEvidence::default())
            .unwrap();
        let word = round::sign_outcome(&sk(0x23), &done.key, &done.outcome, now).unwrap();
        n3.me.storage.add_round_proof(&done.key, word).unwrap();
        let views = [view(&n2, out), view(&n3, out)];
        let told = n1.rounds.catch_up(&n1.me, &terms, &views, now).unwrap();
        let st = &n1.me.storage;
        assert!(st.is_fenced(out, SLOT));
        assert!(st.commitment(out).is_none());
        assert_eq!(st.rounds_for(out)[0].proof.len(), 3);
        // N2 gets N1's word, so it now has a proof
        assert!(proven_fences(&n2.me.storage, &terms, SLOT).is_empty());
        n2.rounds.receive(&n2.me, &told[0].env, now).unwrap();
        assert_eq!(proven_fences(&n2.me.storage, &terms, SLOT).len(), 1);
    }

    #[tokio::test]
    async fn a_kept_slot_counts_by_its_evidence_and_a_lie_about_the_past_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let (out, terms) = (&req.vtxo_outpoint, manifest_view(&req));
        let n2 = [Node::new(dir.path(), 0x22)];
        let t = SLOT + 700;
        let shown = SlotEvidence::of(&intent(&req, 0x22, &prices(SLOT).await).manifest);
        let first = n2[0]
            .rounds
            .begin(&n2[0].me, &terms, SLOT, Reason::SubQuorum, &shown, t)
            .unwrap();
        run(&n2, first, t);
        let kept = view(&n2[0], out);
        let now = SLOT + 5_000;

        // without its evidence the claim is nothing
        let (n1, _) = restart(dir.path(), 0x21, SLOT + 650, SLOT + 2_000);
        n1.rounds.alive.lock().unwrap().take();
        let mut bare = kept.clone();
        bare.1.evidence.clear();
        n1.rounds.catch_up(&n1.me, &terms, &[bare], now).unwrap();
        assert!(n1.me.storage.commitment(out).is_none());
        n1.rounds
            .catch_up(&n1.me, &terms, &[kept], now + 1)
            .unwrap();
        assert_eq!(n1.me.storage.commitment(out), Some((SLOT, xhex(0x33))));

        // a fence at a time when this Nostracle was not away: it would have been in that round
        let late = Node::new(&dir.path().join("b"), 0x21);
        late.lock(0x21, &req);
        late.me
            .storage
            .note_outage(SLOT + 20_000, SLOT + 21_000, SLOT + 21_000)
            .unwrap();
        let liar = Node::new(&dir.path().join("b"), 0x23);
        let first = begin(&liar, &req, Reason::SubQuorum, t);
        run(&[liar], first, t);
        let liar = Node::new(&dir.path().join("b"), 0x23);
        late.rounds
            .catch_up(&late.me, &terms, &[view(&liar, out)], SLOT + 22_000)
            .unwrap();
        assert!(late.me.storage.doubt_on(out, SLOT).is_none());
        assert!(!late.me.storage.is_fenced(out, SLOT));
    }

    #[test]
    fn nothing_is_carried_out_before_catching_up() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let t = SLOT + 700;
        n1.me.storage.note_outage(t - 100, t - 1, t - 1).unwrap();
        begin(&n1, &req, Reason::SubQuorum, t);
        for s in 0..300 {
            n1.rounds.tick(&n1.me, t + 2 * s);
        }
        let end = t + 600;
        assert!(!n1.me.storage.is_fenced(&req.vtxo_outpoint, SLOT));
        assert_eq!(n1.rounds.waiting(&n1.me, end).len(), 1);
        let n2 = Node::new(dir.path(), 0x22);
        let views = [view(&n2, &req.vtxo_outpoint)];
        n1.rounds.catch_up(&n1.me, &terms, &views, end).unwrap();
        n1.rounds.tick(&n1.me, end + 2);
        assert!(n1.me.storage.is_fenced(&req.vtxo_outpoint, SLOT));
    }

    #[test]
    fn an_absence_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        // a new database has missed nothing
        let n1 = Node::new(dir.path(), 0x21);
        n1.rounds.restore(&n1.me, SLOT).unwrap();
        n1.lock(0x21, &req);
        assert!(n1.rounds.is_current(&n1.me, &terms, SLOT + MAX_AWAY_SECS));
        // not noted any more: unreachable, or asleep
        assert!(!n1
            .rounds
            .is_current(&n1.me, &terms, SLOT + MAX_AWAY_SECS + 1));
        assert!(!n1.rounds.alive(&n1.me, SLOT + 30, SLOT + 30).unwrap());
        assert!(n1.rounds.alive(&n1.me, SLOT + 90, SLOT + 91).unwrap());
        assert!(!n1.rounds.is_current(&n1.me, &terms, SLOT + 91));
        // a coin that opened later was not missed
        let mut newer = terms.clone();
        newer.vtxo_outpoint = format!("{}:7", "ee".repeat(32));
        newer.opened_at = SLOT + 100;
        assert!(n1.rounds.is_current(&n1.me, &newer, SLOT + 101));
        // a lost file, with coins in the database: everything may have been missed
        std::fs::remove_file(dir.path().join("33.alive")).unwrap();
        let n1 = Node::new(dir.path(), 0x21);
        assert_eq!(n1.me.storage.last_alive(), Some(0));
        n1.rounds.restore(&n1.me, SLOT + 200).unwrap();
        assert!(!n1.rounds.is_current(&n1.me, &terms, SLOT + 200));
    }

    /// Starting again is not being back: the peers cannot reach it before Tor runs.
    #[test]
    fn a_restart_does_not_hide_an_absence() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let t = SLOT + 700;
        n1.me.storage.note_alive(t).unwrap();
        begin(&n1, &req, Reason::SubQuorum, t);
        drop(n1);
        // it keeps crashing, each time before Tor is up
        for back in [10, 20, 28] {
            let n1 = Node::new(dir.path(), 0x21);
            let again = n1.rounds.restore(&n1.me, t + back).unwrap();
            assert!(!again.is_empty());
            assert_eq!(n1.me.storage.last_alive(), Some(t));
        }
        let n1 = Node::new(dir.path(), 0x21);
        n1.rounds.restore(&n1.me, t + 29).unwrap();
        assert!(n1.rounds.is_current(&n1.me, &terms, t + 30));
        assert!(!n1.rounds.is_current(&n1.me, &terms, t + 31));
        // the try that reached it began in time and ended too late
        assert!(n1.rounds.alive(&n1.me, t + 30, t + 38).unwrap());
        assert!(n1.rounds.running(&req.vtxo_outpoint, SLOT).is_none());
        assert!(!n1.rounds.is_current(&n1.me, &terms, t + 39));
    }

    #[test]
    fn a_clock_that_is_set_back_counts_as_an_absence() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let mut terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let t = SLOT + 10_000;
        *n1.rounds.alive.lock().unwrap() = Some(t);
        // a small correction is none
        assert!(n1.rounds.is_current(&n1.me, &terms, t - 5));
        assert!(!n1.rounds.is_current(&n1.me, &terms, t - 6));
        let now = t - 5_000;
        assert!(n1.rounds.alive(&n1.me, now, now).unwrap());
        assert!(!n1.rounds.is_current(&n1.me, &terms, now));
        // nor is a contract safe that opened, by the old clock, before the jump
        terms.opened_at = t - 100;
        assert!(!n1.rounds.is_current(&n1.me, &terms, now));
        terms.opened_at = OPENED;
        // it catches up by the new clock, without waiting for the old one
        assert_eq!(n1.me.storage.last_absence(), (1, now));
        let n2 = Node::new(dir.path(), 0x22);
        let views = [view(&n2, &req.vtxo_outpoint)];
        n1.rounds.catch_up(&n1.me, &terms, &views, now).unwrap();
        assert!(n1.rounds.is_current(&n1.me, &terms, now));
        // the next absence needs it again
        assert!(n1.rounds.alive(&n1.me, now + 60, now + 60).unwrap());
        assert!(!n1.rounds.is_current(&n1.me, &terms, now + 60));
    }

    /// What N3 can claim alone after a real absence: only rounds that this Nostracle can have
    /// missed, and never against one it took part in or a payout it signed.
    #[test]
    fn one_word_makes_only_a_missed_slot_doubtful() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let (out, terms) = (&req.vtxo_outpoint, manifest_view(&req));
        let (from, to) = (SLOT + 1_000, SLOT + 10_000);
        let claims = |slot: u64, reason: Reason| {
            let key = key_of(&terms, slot, reason);
            let word = round::sign_outcome(&sk(0x23), &key, &RoundOutcome::Fence, from).unwrap();
            let n3 = Node::new(dir.path(), 0x23);
            let (_, mut v) = view(&n3, out);
            v.rounds = vec![StoredRound {
                key,
                outcome: RoundOutcome::Fence,
                proof: vec![word],
            }];
            [(xhex(0x23), v)]
        };
        let doubted = |name: &str, slot: u64, reason: Reason, prepare: &dyn Fn(&Node)| {
            let n1 = Node::new(&dir.path().join(name), 0x21);
            n1.lock(0x21, &req);
            prepare(&n1);
            n1.me.storage.note_outage(from, to, to).unwrap();
            n1.rounds
                .catch_up(&n1.me, &terms, &claims(slot, reason), to + 400)
                .unwrap();
            n1.me.storage.doubt_on(out, slot).is_some()
        };
        let none = |_: &Node| ();
        assert!(doubted("a", SLOT, Reason::SubQuorum, &none));
        // its round could not start before this Nostracle was back
        assert!(!doubted("b", SLOT + 9_600, Reason::SubQuorum, &none));
        // no slot of the contract
        assert!(!doubted("c", SLOT + 1, Reason::SubQuorum, &none));
        assert!(!doubted("d", OPENED - 600, Reason::SubQuorum, &none));
        // such a round never fences
        assert!(!doubted("e", SLOT, Reason::Requester, &none));
        let kept = |priced| {
            move |n: &Node| {
                let key = key_of(
                    &manifest_view(&request(0x33, SLOT)),
                    SLOT,
                    Reason::SubQuorum,
                );
                let keep = RoundOutcome::Keep {
                    requester: xhex(0x33),
                    priced,
                };
                n.me.storage
                    .apply_round(&key, &keep, &SlotEvidence::default())
                    .unwrap();
            }
        };
        // it took part in that round
        assert!(!doubted("f", SLOT, Reason::SubQuorum, &kept(false)));
        // kept without prices, another round may still have fenced it
        assert!(doubted("g", SLOT, Reason::Unpriceable, &kept(false)));
        assert!(!doubted("h", SLOT, Reason::Unpriceable, &kept(true)));
    }

    /// Nothing goes out before it is stored, and nothing is lost when that fails for a while.
    #[test]
    fn round_messages_wait_until_they_are_stored() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let nodes = [Node::new(dir.path(), 0x21), Node::new(dir.path(), 0x22)];
        let (n1, n2) = (&nodes[0], &nodes[1]);
        n1.lock(0x21, &req);
        n2.lock(0x22, &req);
        let t = SLOT + 700;
        let first = begin(n1, &req, Reason::SubQuorum, t);
        let state2 = n2.rounds.receive(&n2.me, &first[0].env, t).unwrap();
        let env = &state2[0].env;

        // the temporary file cannot be created where a directory stands
        let block = dir.path().join("33.json.tmp");
        std::fs::create_dir(&block).unwrap();
        let key = key_of(&manifest_view(&req), SLOT, Reason::SubQuorum);
        let shown = || {
            let running = n1.rounds.running.lock().unwrap();
            serde_json::to_string(&running[&key]).unwrap()
        };
        let before = shown();
        let e = n1.rounds.receive(&n1.me, env, t + 1).unwrap_err();
        assert!(e.is::<NotStored>());
        assert_eq!(shown(), before);
        std::fs::remove_dir(&block).unwrap();
        n1.rounds.receive(&n1.me, env, t + 2).unwrap();
        assert_ne!(shown(), before);

        std::fs::create_dir(&block).unwrap();
        let round2 = t + round::ROUND1_SECS + 1;
        assert!(n1.rounds.tick(&n1.me, round2).is_empty());
        assert!(n1.rounds.tick(&n1.me, round2 + 2).is_empty());
        std::fs::remove_dir(&block).unwrap();
        let late = n1.rounds.tick(&n1.me, round2 + 4);
        assert!(late.iter().any(|o| o.env.kind == KIND_FORWARD));
        assert!(n1.rounds.tick(&n1.me, round2 + 6).is_empty());
    }

    /// Made-up coins are neither kept nor in the way of the real ones.
    #[tokio::test(flavor = "current_thread")]
    async fn made_up_coins_do_not_hold_up_catching_up() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::oracle::now();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        n1.me
            .storage
            .note_outage(0, now - 1_000, now - 1_000)
            .unwrap();
        // N2 and N3 answer; no chain server does
        let http = reqwest::Client::new();
        let mut urls = std::collections::HashMap::new();
        for n in [0x22u8, 0x23] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            urls.insert(xhex(n), url);
            let node = Node::new(dir.path(), n);
            let state = crate::peer_api::ApiState::new(node.me.storage.clone(), sk(n));
            tokio::spawn(
                async move { axum::serve(listener, crate::peer_api::router(state)).await },
            );
        }
        let ctx = crate::intent::PeerCtx {
            http: http.clone(),
            nostr: None,
            secret: sk(0x21),
            own_hex: xhex(0x21),
            storage: n1.me.storage.clone(),
            overrides: urls,
            rounds: n1.rounds.clone(),
            own_url: None,
            chain: Arc::new(crate::chain::Chain::new(
                http,
                &["http://127.0.0.1:1".to_string()],
                &[],
            )),
        };
        let calls = crate::intent::PeerCalls::default();
        let made_up = |i: usize| {
            let mut m = terms.clone();
            m.vtxo_outpoint = format!("{}:{i}", "ee".repeat(32));
            m
        };
        for i in 0..100 {
            calls.catch_up(&ctx, &made_up(i), now);
        }
        calls.catch_up(&ctx, &terms, now);
        for _ in 0..100 {
            if n1.me.storage.coins_behind().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(n1.me.storage.coins_behind().is_empty());
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        for i in 0..100 {
            let out = made_up(i).vtxo_outpoint;
            assert!(n1.me.storage.coin_records(&out).is_none());
            assert!(!n1.me.storage.is_caught_up(&out, OPENED));
        }
    }

    /// P1: the relays give nothing; the peers' own answers complete the prices of a slot.
    #[tokio::test(flavor = "current_thread")]
    async fn prices_are_read_from_the_peers() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::oracle::now();
        let slot = (now - 4_800) / 600 * 600;
        let opened = slot - 43_200;
        let req = make_v6_exit_request("short", "EUR", 0x33, opened, opened + 600, slot).0;
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let all = prices(slot).await;
        let keep_own = |n: &Node, p: &blind::SlotAttestationProof| {
            let event = |j: &str| Some(nostr_sdk::Event::from_json(j).unwrap());
            let id = format!("{}-{slot}", Fiat::Eur.pair());
            n.me.storage
                .update_nostr(&id, |r| {
                    r.announcement = event(&p.announcement_event_json);
                    r.attestation = event(&p.attestation_event_json);
                })
                .unwrap();
        };
        // N2 has its own price; N3 is down, but N2 froze N3's price with its own
        let n2 = Node::new(dir.path(), 0x22);
        keep_own(&n2, &all[1]);
        let quorum = &terms.oracle_pubkeys_hex;
        let key = blind::frozen_slot_key("EUR", slot, quorum, terms.oracle_quorum_threshold);
        n2.me.storage.freeze_slot(&key, all[1..].to_vec()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = crate::peer_api::ApiState::new(n2.me.storage.clone(), sk(0x22));
        tokio::spawn(async move { axum::serve(listener, crate::peer_api::router(state)).await });
        let http = reqwest::Client::new();
        let ctx = |overrides| crate::intent::PeerCtx {
            http: http.clone(),
            nostr: None,
            secret: sk(0x21),
            own_hex: xhex(0x21),
            storage: n1.me.storage.clone(),
            overrides,
            rounds: n1.rounds.clone(),
            own_url: None,
            chain: Arc::new(crate::chain::Chain::new(http.clone(), &[], &[])),
        };
        let both = ctx([(xhex(0x22), url.clone()), (xhex(0x23), url)].into());
        let calls = crate::intent::PeerCalls::default();

        // only for the contract and the slot it locked
        let mut other = terms.clone();
        other.contract_id = "another".into();
        assert!(!calls.peer_prices(&both, &other, slot, now).1);
        assert!(!calls.peer_prices(&both, &terms, slot - 600, now).1);
        assert!(!calls.peer_prices(&both, &terms, slot, slot - 1).1);

        // the first call only starts asking; "N3" answers with N2's key, which counts for nothing
        let (found, waits) = calls.peer_prices(&both, &terms, slot, now);
        assert!(found.is_empty() && waits);
        let mut found = vec![];
        for _ in 0..100 {
            let waits;
            (found, waits) = calls.peer_prices(&both, &terms, slot, now);
            if !waits {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let authors: Vec<_> = found.iter().map(|(a, _)| a.clone()).collect();
        let mut expected = vec![xhex(0x22), xhex(0x23)];
        expected.sort();
        assert_eq!(authors, expected);

        // with its own price that is all of them: the median of 3, also without any relay
        keep_own(&n1, &all[0]);
        let own = blind::own_slot_proof(&n1.me.storage, Fiat::Eur, slot).unwrap();
        let mut proofs = vec![own];
        proofs.extend(found.into_iter().map(|(_, p)| p));
        let price = blind::verify_slot_median_price(
            "EUR", slot, quorum, 2, &proofs, "", None, slot, // within the grace
        );
        assert_eq!(price.unwrap(), 60_000.0);
    }

    /// A context in which no peer has an address, so every peer is silent.
    fn silent_peers(n: &Node) -> crate::intent::PeerCtx {
        let http = reqwest::Client::new();
        crate::intent::PeerCtx {
            http: http.clone(),
            nostr: None,
            secret: n.me.secret,
            own_hex: n.me.own_hex.clone(),
            storage: n.me.storage.clone(),
            overrides: Default::default(),
            rounds: n.rounds.clone(),
            own_url: None,
            chain: Arc::new(crate::chain::Chain::new(http, &[], &[])),
        }
    }

    async fn pass(secs: u64) {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
    }

    /// A silent peer holds up pricing for Δ at most, once; it is asked again without waiting.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_silent_peer_delays_pricing_once() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let ctx = silent_peers(&n1);
        let calls = crate::intent::PeerCalls::default();
        let waits = |at| calls.peer_prices(&ctx, &terms, SLOT, at).1;
        let t = SLOT + 4_000;
        assert!(waits(t));
        pass(DELTA_SECS - 1).await;
        assert!(waits(t + DELTA_SECS - 1));
        pass(2).await;
        assert!(!waits(t + DELTA_SECS + 1));
        // also much later, and while it is asked again
        for later in [400, 5_000, 80_000] {
            assert!(!waits(t + later));
            pass(1).await;
            assert!(!waits(t + later + 1));
            pass(DELTA_SECS).await;
        }
    }

    /// Asking during the grace does not count: a peer may show its price late in it.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn peers_are_asked_again_once_the_grace_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let req = request(0x33, SLOT);
        let terms = manifest_view(&req);
        let n1 = Node::new(dir.path(), 0x21);
        n1.lock(0x21, &req);
        let ctx = silent_peers(&n1);
        let calls = crate::intent::PeerCalls::default();
        let waits = |at| calls.peer_prices(&ctx, &terms, SLOT, at).1;
        let end = SLOT + blind::SLOT_GRACE_SECS;
        assert!(waits(end - 100));
        pass(DELTA_SECS + 1).await;
        assert!(waits(end - 39)); // it ended, but within the grace
        assert!(waits(end)); // at once, without the pause before a retry
        pass(DELTA_SECS + 1).await;
        assert!(!waits(end + DELTA_SECS + 1));
    }

    /// Slots with a silent peer that are asked for again and again do not keep out a new slot.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn asking_again_leaves_room_for_new_slots() {
        let dir = tempfile::tempdir().unwrap();
        let calls = crate::intent::PeerCalls::default();
        let slots: Vec<_> = (0..18)
            .map(|i| {
                let slot = SLOT + i * 600;
                let req = request(0x33, slot);
                let n = Node::new(&dir.path().join(i.to_string()), 0x21);
                n.lock(0x21, &req);
                (silent_peers(&n), manifest_view(&req), slot)
            })
            .collect();
        let waits = |i: usize, at| {
            let (ctx, terms, slot) = &slots[i];
            calls.peer_prices(ctx, terms, *slot, at).1
        };
        let t = SLOT + 18 * 600 + blind::SLOT_GRACE_SECS;
        assert!((0..17).all(|i| waits(i, t)));
        assert_eq!(calls.slots_asked(), 16); // the last one waits for room
        pass(DELTA_SECS + 1).await;
        let t = t + DELTA_SECS + 1;
        assert!((0..16).all(|i| !waits(i, t)) && waits(16, t));
        pass(DELTA_SECS + 1).await;
        assert!(!waits(16, t + DELTA_SECS + 1));
        // all of them again, as often as an attacker likes; the new slot waits for Δ only
        let t = t + 1_000;
        assert!((0..17).all(|i| !waits(i, t)));
        assert!(waits(17, t));
        pass(DELTA_SECS + 1).await;
        assert!(!waits(17, t + DELTA_SECS + 1));
    }

    /// After an absence, held messages of dropped rounds go; its stored word is still sent.
    #[test]
    fn away_keeps_only_held_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let n = Node::new(dir.path(), 0x21);
        let message = |kind: &str| Outgoing {
            peers: vec![xhex(0x22)],
            env: Envelope::sign(&sk(0x21), kind, ROUND_PATH, &"x", SLOT).unwrap(),
        };
        let held = [KIND_STATE, KIND_OUTCOME, KIND_FORWARD].map(message);
        n.rounds.held.lock().unwrap().extend(held);
        n.rounds.away(&n.me, SLOT, SLOT + 1_000).unwrap();
        let sent = n.rounds.tick(&n.me, SLOT + 1_000);
        let kinds: Vec<_> = sent.iter().map(|m| m.env.kind.as_str()).collect();
        assert_eq!(kinds, [KIND_OUTCOME]);
    }

    /// Only valid attestations of the quorum for this very slot count, whoever shows them.
    #[tokio::test]
    async fn a_peer_cannot_show_a_false_price() {
        let req = manifest_view(&request(0x33, SLOT));
        let all = prices(SLOT).await;
        let key = blind::frozen_slot_key("EUR", SLOT, &req.oracle_pubkeys_hex, 2);
        let view = |own: &blind::SlotAttestationProof, frozen: Vec<_>| crate::peer_api::SlotView {
            event_id: String::new(),
            announcement: Some(own.announcement_event_json.clone()),
            attestation: Some(own.attestation_event_json.clone()),
            frozen: [(key.clone(), frozen)].into(),
        };
        let count = |v| crate::intent::view_prices(&req, SLOT, &v).len();
        assert_eq!(count(view(&all[0], vec![])), 1);
        assert_eq!(count(view(&all[0], all.clone())), 3);
        // of another slot, of a stranger, or with another's attestation
        let late = make_slot_proof(0x23, Fiat::Eur, SLOT + 600, 60_000).await;
        let stranger = make_slot_proof(0x55, Fiat::Eur, SLOT, 60_000).await;
        let mut mixed = all[1].clone();
        mixed.attestation_event_json = all[2].attestation_event_json.clone();
        assert_eq!(count(view(&late, vec![stranger, mixed])), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn catching_up_over_http() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::oracle::now();
        let slot = (now - 1_800) / 600 * 600;
        let opened = slot - 43_200;
        let req = make_v6_exit_request("short", "EUR", 0x33, opened, opened + 600, slot).0;
        let http = reqwest::Client::new();
        let mut urls = std::collections::HashMap::new();
        let mut served = vec![];
        for n in [0x21u8, 0x22] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            urls.insert(
                xhex(n),
                format!("http://{}", listener.local_addr().unwrap()),
            );
            served.push((n, listener));
        }
        // N3 answers as well, so nobody waits for Δ
        let n3 = Node::new(dir.path(), 0x23);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.insert(
            xhex(0x23),
            format!("http://{}", listener.local_addr().unwrap()),
        );
        let state = crate::peer_api::ApiState::new(n3.me.storage.clone(), sk(0x23));
        tokio::spawn(async move { axum::serve(listener, crate::peer_api::router(state)).await });
        let mut ctxs = vec![];
        for (n, listener) in served {
            let node = Node::new(dir.path(), n);
            node.lock(n, &req);
            let ctx = crate::intent::PeerCtx {
                http: http.clone(),
                nostr: None,
                secret: sk(n),
                own_hex: xhex(n),
                storage: node.me.storage.clone(),
                overrides: urls.clone(),
                rounds: node.rounds.clone(),
                own_url: Some(urls[&xhex(n)].clone()),
                chain: Arc::new(crate::chain::Chain::new(http.clone(), &[], &[])),
            };
            let calls = crate::intent::PeerCalls::default();
            let state = crate::peer_api::ApiState::new(node.me.storage.clone(), sk(n))
                .with_peers(ctx.clone(), calls.clone());
            tokio::spawn(
                async move { axum::serve(listener, crate::peer_api::router(state)).await },
            );
            ctxs.push((node, ctx, calls));
        }
        let (n2, ctx2, calls2) = &ctxs[1];
        n2.me
            .storage
            .note_outage(now - 5_000, now - 1_000, now - 1_000)
            .unwrap();

        // It does not answer N1's intent before it caught up, which the question itself starts.
        let mut ask = intent(&req, 0x21, &prices(slot).await);
        ask.created_at = now;
        let path = crate::intent::SIGN_INTENT_PATH;
        let env = Envelope::sign(&sk(0x21), "sign-intent", path, &ask, now).unwrap();
        let url = &urls[&xhex(0x22)];
        let post = || crate::intent::post_intent(&http, url, &env, &n2.me.own_hex);
        assert!(post().await.is_err());
        assert!(n2.me.storage.commitment(&req.vtxo_outpoint).is_none());
        for _ in 0..100 {
            if n2.me.storage.coins_behind().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(post().await.unwrap().status, IntentStatus::Ok);

        // It notes that its peers can reach it.
        let watch = calls2.watch_reach(ctx2);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), watch).await;
        assert!(n2.me.storage.last_alive().is_some_and(|t| t >= now));
    }
}
