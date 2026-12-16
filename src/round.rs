//! Build step 3, part C3 (`drafts/part-c-design.md`, 3.4): the agreement round (B2) with which
//! the Nostracles decide together what happens to a slot of a coin.
//!
//! This module is the protocol only: no network, no clock and no storage. Messages and the time
//! go in, messages to send and the outcome come out. With 3 Nostracles of which 1 may be
//! malicious, two honest ones always reach the same outcome, as long as they answer each other
//! within Δ and their clocks differ by at most ε (Dolev-Strong with two rounds):
//!
//! - **Round 1:** each Nostracle sends a signed [`StateMsg`] with everything it knows of the slot.
//! - **Round 2:** each forwards, signed by itself, every round-1 message that taught it something.
//!   A message first shown in round 2 counts only with two signatures, so a malicious Nostracle
//!   cannot show evidence to one honest Nostracle at the last moment.
//!
//! The outcome is a function of the *set* of facts in those messages ([`Facts`]). Each fact is
//! signed by whoever it is about, and the number of facts is bounded, so a malicious Nostracle
//! can add facts but never make the sets differ, and cannot fill the memory either.

use crate::blind::{self, SlotAttestationProof, TWO_ORACLE_MAX_SPREAD};
use crate::dispute::{self, DisputeRequest};
use crate::peer_api::{Envelope, CLOCK_SKEW_SECS, DELTA_SECS};
use crate::storage::SlotEvidence;
use anyhow::{ensure, Result};
use kormir::bitcoin::secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The path of the round call.
pub const ROUND_PATH: &str = "/v1/round";
/// Envelope types.
pub const KIND_START: &str = "round-start";
pub const KIND_STATE: &str = "round-state";
pub const KIND_FORWARD: &str = "round-forward";
pub const KIND_OUTCOME: &str = "round-outcome";
/// Round 1 ends this long after `started_at`. A malicious initiator may start the round late and
/// with one honest Nostracle only: that one learns of it by Δ + ε, the other by 2Δ + 2ε, and the
/// other's state is back by 3Δ + 2ε.
pub const ROUND1_SECS: u64 = 3 * DELTA_SECS + 2 * CLOCK_SKEW_SECS;
/// The caller calls [`Round::tick`] at least this often: a Nostracle passes on what it learned up
/// to this long after round 1 ended.
pub const TICK_SECS: u64 = 5;
/// Round 2, and the round, ends this long after `started_at`.
pub const ROUND2_SECS: u64 = ROUND1_SECS + TICK_SECS + DELTA_SECS + CLOCK_SKEW_SECS;
/// Largest payload of a state message. A larger one is refused by every Nostracle alike, so a
/// message one of them accepts can always be forwarded.
pub const MAX_STATE_BYTES: usize = 192 * 1024;
/// A lock record or attestation proof larger than this counts for nobody. A malicious Nostracle
/// could otherwise make its own so large that an honest statement holding it is refused.
pub const MAX_RECORD_BYTES: usize = 4 * 1024;
pub const MAX_PROOF_BYTES: usize = 16 * 1024;
/// The same for the contract terms (`terms`) in a state message.
pub const MAX_TERMS_BYTES: usize = 48 * 1024;

/// Why a round runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Too few Nostracles locked the slot (P5).
    SubQuorum,
    /// Too few Nostracles priced the slot (P5).
    Unpriceable,
    /// The slot has a `Cert_2` for both parties, and the Nostracles are committed to different
    /// ones. The round picks one; it never fences.
    Requester,
}

/// The slot a round is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoundKey {
    pub outpoint: String,
    pub manifest_hash_hex: String,
    pub slot: u64,
    pub reason: Reason,
}

/// One start of a round. Of two starts for one key, the lower wins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Start {
    pub started_at: u64,
    pub initiator: String,
}

/// What the initiator signs to start a round. Small, so every state message can carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMsg {
    pub key: RoundKey,
    pub start: Start,
}

/// What a Nostracle knows of the slot when it joins the round.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Statement {
    /// All `kind: 8882` records it knows for the slot, its own among them.
    pub lock_records: Vec<String>,
    /// All attestations it knows for the slot, its own among them.
    pub slot_attestations: Vec<SlotAttestationProof>,
    /// The requester it committed the slot for, or signed it for.
    pub committed_for: Option<String>,
}

/// A round-1 message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMsg {
    pub key: RoundKey,
    pub start: Start,
    /// The contract terms both parties signed.
    pub manifest: DisputeRequest,
    pub statement: Statement,
    /// The initiator's signed [`StartMsg`].
    pub start_env: Envelope,
}

/// A round-2 message: one round-1 message, passed on and signed by another Nostracle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardMsg {
    pub key: RoundKey,
    pub start: Start,
    pub message: Envelope,
}

/// What a round decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundOutcome {
    /// All fence the slot: no Nostracle ever signs it.
    Fence,
    /// All keep the slot, for this requester. `priced`: the slot has its prices too, so it is
    /// committed. Without them it is only locked, and an `unpriceable` round may still fence it:
    /// otherwise a malicious Nostracle that locks every slot could hold a coin on a slot that
    /// never gets a price.
    Keep { requester: String, priced: bool },
}

/// A Nostracle's signed word on an outcome. Two of them, by two Nostracles of the quorum, are a
/// proof: a malicious one cannot make it alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeMsg {
    pub key: RoundKey,
    pub outcome: RoundOutcome,
}

/// The first moment a round for `slot` may start. The same for every Nostracle: it depends on
/// the contract and the slot only, never on local knowledge or settings, because two honest
/// Nostracles that disagree on whether a round is valid could decide differently. The
/// requester's own wait of 2 hours is therefore no part of it; that stays a rule for new locks.
pub fn earliest_start(manifest: &DisputeRequest, slot: u64, reason: Reason) -> u64 {
    match reason {
        Reason::SubQuorum => slot
            .saturating_add(manifest.slot_interval_secs)
            .saturating_add(blind::SLOT_FENCE_SECS),
        Reason::Unpriceable => slot
            .saturating_add(blind::SLOT_GRACE_SECS)
            .saturating_add(blind::SLOT_FENCE_SECS),
        Reason::Requester => slot,
    }
}

/// The facts of a slot that the messages of a round show. Bounded: at most one lock per
/// (Nostracle, party), two prices per Nostracle and one commitment per (Nostracle, party).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    /// (Nostracle, requester) of the valid lock records on the slot.
    locks: BTreeSet<(String, String)>,
    /// Per Nostracle, the first price it attested, and one more if that is the first to agree with
    /// another Nostracle's (`agree`). Which first price a malicious one showed may differ between
    /// Nostracles; whether two agree does not, as an honest one's price is in its own statement.
    prices: BTreeMap<String, BTreeSet<u64>>,
    /// (Nostracle, requester) of the commitments they state.
    committed: BTreeSet<(String, String)>,
}

impl Facts {
    /// Add what `statement` by `signer` shows; whether anything was new. Invalid parts are
    /// skipped, by every Nostracle alike.
    fn add(
        &mut self,
        manifest: &DisputeRequest,
        slot: u64,
        signer: &str,
        statement: &Statement,
    ) -> bool {
        let mut new = false;
        for record in &statement.lock_records {
            new |= self.add_record(manifest, slot, record);
        }
        // twice, so the order within a statement does not matter (`prices`)
        for proof in statement
            .slot_attestations
            .iter()
            .chain(&statement.slot_attestations)
        {
            new |= self.add_proof(manifest, slot, proof);
        }
        if let Some(r) = &statement.committed_for {
            let r = r.trim().to_lowercase();
            if parties(manifest).contains(&r) {
                new |= self.committed.insert((signer.to_string(), r));
            }
        }
        new
    }

    fn add_record(&mut self, manifest: &DisputeRequest, slot: u64, record: &String) -> bool {
        if record.len() > MAX_RECORD_BYTES {
            return false;
        }
        let mut new = false;
        for (author, locks) in blind::lock_holders(manifest, "", std::slice::from_ref(record)) {
            for (_, requester) in locks.into_iter().filter(|(s, _)| *s == slot) {
                new |= self.locks.insert((author.clone(), requester));
            }
        }
        new
    }

    fn add_proof(
        &mut self,
        manifest: &DisputeRequest,
        slot: u64,
        proof: &SlotAttestationProof,
    ) -> bool {
        if proof.announcement_event_json.len() + proof.attestation_event_json.len()
            > MAX_PROOF_BYTES
        {
            return false;
        }
        let Ok((author, price)) = blind::slot_proof_price(
            &manifest.currency,
            slot,
            &manifest.oracle_pubkeys_hex,
            proof,
        ) else {
            return false;
        };
        let counts = !self.prices.contains_key(&author)
            || !self.two_agree()
                && self
                    .prices
                    .iter()
                    .any(|(a, ps)| *a != author && ps.iter().any(|p| agree(*p, price)));
        counts && self.prices.entry(author).or_default().insert(price)
    }

    /// Whether two Nostracles attested prices that agree.
    fn two_agree(&self) -> bool {
        self.prices.iter().any(|(a, ps)| {
            self.prices
                .iter()
                .any(|(b, qs)| a < b && ps.iter().any(|p| qs.iter().any(|q| agree(*p, *q))))
        })
    }

    /// The parties for whom the slot has a `Cert_2`.
    fn certified(&self, manifest: &DisputeRequest) -> Vec<String> {
        let need = blind::cert_size(manifest.oracle_quorum_threshold);
        parties(manifest)
            .into_iter()
            .filter(|r| self.locks.iter().filter(|(_, x)| x == r).count() >= need)
            .collect()
    }

    /// Whether the attestations can price the slot, as `blind::verify_slot_median_price` would
    /// for some set of them: enough Nostracles, and two that stand alone must agree.
    fn priced(&self, manifest: &DisputeRequest) -> bool {
        let n = self.prices.len();
        n >= blind::cert_size(manifest.oracle_quorum_threshold) && (n > 2 || self.two_agree())
    }

    /// What the round decides on these facts.
    ///
    /// Of two parties with a `Cert_2`, the one with the most commitments is kept; on a tie, the
    /// lower pubkey. A slot that an honest Nostracle signed for R has the other honest one
    /// committed to R too (`sign-intent`, B1). So R has two commitments, the other party at most
    /// the malicious one's, and the round never turns a signed slot to the other party.
    fn decide(&self, manifest: &DisputeRequest, reason: Reason) -> RoundOutcome {
        let priced = self.priced(manifest);
        let support = |r: &String| self.committed.iter().filter(|(_, x)| x == r).count();
        let best = self
            .certified(manifest)
            .into_iter()
            .min_by_key(|r| (std::cmp::Reverse(support(r)), r.clone()));
        match best {
            Some(requester) if priced || reason != Reason::Unpriceable => {
                RoundOutcome::Keep { requester, priced }
            }
            _ => RoundOutcome::Fence,
        }
    }
}

impl Statement {
    /// Only the parts that show something, once each, so an honest statement always fits in
    /// `MAX_STATE_BYTES` whatever a malicious Nostracle published.
    fn tidy(&self, manifest: &DisputeRequest, slot: u64) -> Self {
        let mut facts = Facts::default();
        let proofs = &self.slot_attestations;
        Self {
            lock_records: self
                .lock_records
                .iter()
                .filter(|r| facts.add_record(manifest, slot, r))
                .cloned()
                .collect(),
            slot_attestations: proofs
                .iter()
                .chain(proofs) // as in `Facts::add`
                .filter(|p| facts.add_proof(manifest, slot, p))
                .cloned()
                .collect(),
            committed_for: self.committed_for.clone(),
        }
    }
}

/// Whether two prices alone can price a slot, as `blind::verify_slot_median_price` says.
fn agree(a: u64, b: u64) -> bool {
    let (a, b) = (a as f64, b as f64);
    (a - b).abs() / ((a + b) / 2.0) <= TWO_ORACLE_MAX_SPREAD
}

/// The contract in `manifest` without what belongs to one request: transactions, signatures on
/// them, records and attestations. The manifest hash covers none of those, so a malicious
/// Nostracle could fill them until an honest one's own message is too large
/// (Antigravity's review of PR 44).
pub fn terms(manifest: &DisputeRequest) -> DisputeRequest {
    let mut m = manifest.clone();
    for s in [
        &mut m.raw_tx_hex,
        &mut m.raw_ck_tx_hex,
        &mut m.checkpoint_tapscript_hex,
        &mut m.final_ark_tx_b64,
        &mut m.ark_stage,
        &mut m.dispute_mode,
    ] {
        s.clear();
    }
    for s in [
        &mut m.sighash_hex,
        &mut m.ark_sighash_hex,
        &mut m.ck_sighash_hex,
        &mut m.user_exit_sig_hex,
        &mut m.party_sig_hex,
        &mut m.party_ark_sig_hex,
        &mut m.party_ck_sig_hex,
    ] {
        *s = None;
    }
    m.near_ark_expiry = false;
    m.lock_records.clear();
    m.slot_attestations.clear();
    m
}

fn parties(manifest: &DisputeRequest) -> BTreeSet<String> {
    [&manifest.user_pubkey_hex, &manifest.lp_pubkey_hex]
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect()
}

fn quorum(manifest: &DisputeRequest) -> BTreeSet<String> {
    manifest
        .oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect()
}

/// `env` as a state message: signed, for a contract both parties signed, by a Nostracle of its
/// quorum, not too large, and about the contract it names. No clock in here.
pub(crate) fn open_state(env: &Envelope) -> Result<(String, StateMsg)> {
    ensure!(
        env.payload_json.len() <= MAX_STATE_BYTES,
        "the state message is too large"
    );
    let (signer, mut msg): (String, StateMsg) = env.open_any_age(KIND_STATE, ROUND_PATH)?;
    // what is left may still be padded (spaces, the fields of other versions): one limit for all
    msg.manifest = terms(&msg.manifest);
    ensure!(
        serde_json::to_string(&msg.manifest)?.len() <= MAX_TERMS_BYTES,
        "the contract terms are too large"
    );
    ensure!(
        msg.manifest.manifest_version >= 6,
        "not a blind-oracle contract"
    );
    ensure!(
        msg.key.manifest_hash_hex
            == hex::encode(dispute::compute_manifest_hash_v6_fields(&msg.manifest))
            && msg.key.outpoint == msg.manifest.vtxo_outpoint.trim().to_lowercase(),
        "the message names another contract than it carries"
    );
    let quorum = quorum(&msg.manifest);
    ensure!(
        quorum.contains(&signer) && quorum.contains(&msg.start.initiator),
        "not from the coin's quorum"
    );
    dispute::verify_manifest_signatures(&msg.manifest)?;
    Ok((signer, msg))
}

/// Check that `msg` may make a Nostracle join its round, for every Nostracle alike: a start
/// signed by its initiator, for an aligned slot of the contract and not too early. Every joining
/// message of a `requester` round must show the conflict itself.
pub(crate) fn check_start(signer: &str, msg: &StateMsg) -> Result<()> {
    let m = &msg.manifest;
    let (initiator, start): (String, StartMsg) =
        msg.start_env.open_any_age(KIND_START, ROUND_PATH)?;
    ensure!(
        initiator == msg.start.initiator && start.key == msg.key && start.start == msg.start,
        "the message carries no start of its round"
    );
    ensure!(
        m.slot_interval_secs > 0
            && msg.key.slot.is_multiple_of(m.slot_interval_secs)
            && msg.key.slot >= m.opened_at,
        "not a slot of the contract"
    );
    ensure!(
        msg.start.started_at.saturating_add(CLOCK_SKEW_SECS)
            >= earliest_start(m, msg.key.slot, msg.key.reason),
        "the round starts too early"
    );
    if msg.key.reason == Reason::Requester {
        let mut facts = Facts::default();
        facts.add(m, msg.key.slot, signer, &msg.statement);
        ensure!(
            facts.certified(m).len() == 2 && facts.priced(m),
            "no conflict between two certified requesters"
        );
    }
    Ok(())
}

/// What to do after a call into a round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this to every peer of the coin's quorum.
    Send(Envelope),
    /// The round is over. The caller stores the outcome before it acts on it.
    Decided(RoundOutcome),
}

/// One running round. Stored as it is, so a short restart does not lose it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Round {
    key: RoundKey,
    start: Start,
    manifest: DisputeRequest,
    /// This Nostracle's own statement. Fixed when it joins: from then on it answers no
    /// `sign-intent` for the slot.
    statement: Statement,
    facts: Facts,
    /// The records and proofs behind `facts`.
    evidence: SlotEvidence,
    /// This Nostracle's own state message: a peer that has not joined yet can join with it.
    own_env: Envelope,
    /// Peers' round-1 messages that taught this Nostracle something, to pass on in round 2.
    learned: Vec<Envelope>,
    forwarded: bool,
    decided: bool,
}

impl Round {
    /// Start a round at `now`. Returns it with the messages to send.
    pub fn start(
        secret: &SecretKey,
        own_hex: &str,
        manifest: &DisputeRequest,
        slot: u64,
        reason: Reason,
        statement: Statement,
        now: u64,
    ) -> Result<(Self, Vec<Action>)> {
        let own = own_hex.trim().to_lowercase();
        let manifest = terms(manifest);
        let key = RoundKey {
            outpoint: manifest.vtxo_outpoint.trim().to_lowercase(),
            manifest_hash_hex: hex::encode(dispute::compute_manifest_hash_v6_fields(&manifest)),
            slot,
            reason,
        };
        let start = Start {
            started_at: now,
            initiator: own.clone(),
        };
        let start_msg = StartMsg {
            key: key.clone(),
            start: start.clone(),
        };
        let start_env = Envelope::sign(secret, KIND_START, ROUND_PATH, &start_msg, now)?;
        Self::open(
            secret, &own, key, start, manifest, start_env, statement, now,
        )
    }

    /// Join the round that `env` belongs to, with this Nostracle's own `statement` (asked for
    /// only once the start checks out). Returns the round and the messages to send.
    ///
    /// In time is: until Δ + ε after the start when only its initiator shows it, and until
    /// 2Δ + 2ε once another Nostracle joined it.
    pub fn join(
        secret: &SecretKey,
        own_hex: &str,
        env: &Envelope,
        statement: impl FnOnce(&RoundKey, &DisputeRequest) -> Statement,
        now: u64,
    ) -> Result<(Self, Vec<Action>)> {
        let own = own_hex.trim().to_lowercase();
        let (signer, msg) = open_state(env)?;
        ensure!(signer != own, "a message of this Nostracle itself");
        ensure!(
            quorum(&msg.manifest).contains(&own),
            "this Nostracle is not in the coin's quorum"
        );
        check_start(&signer, &msg)?;
        // Wider on both sides once passed on: what one honest Nostracle joined, the other must
        // still be able to join on its own clock.
        let (ahead, limit) = if signer == msg.start.initiator {
            (CLOCK_SKEW_SECS, DELTA_SECS + CLOCK_SKEW_SECS)
        } else {
            (2 * CLOCK_SKEW_SECS, 2 * DELTA_SECS + 2 * CLOCK_SKEW_SECS)
        };
        let at = msg.start.started_at;
        ensure!(
            at <= now.saturating_add(ahead),
            "the round starts in the future"
        );
        ensure!(
            now <= at.saturating_add(limit),
            "the start came too late to join"
        );
        let mut own_statement = statement(&msg.key, &msg.manifest);
        if msg.key.reason == Reason::Requester {
            // the conflict that made this Nostracle join must make the next one join too
            own_statement
                .lock_records
                .extend(msg.statement.lock_records.iter().cloned());
            own_statement
                .slot_attestations
                .extend(msg.statement.slot_attestations.iter().cloned());
        }
        let (mut round, actions) = Self::open(
            secret,
            &own,
            msg.key.clone(),
            msg.start.clone(),
            msg.manifest.clone(),
            msg.start_env.clone(),
            own_statement,
            now,
        )?;
        round.learn(env, &signer, &msg.statement);
        Ok((round, actions))
    }

    /// Enter the round with this Nostracle's own state message.
    #[allow(clippy::too_many_arguments)]
    fn open(
        secret: &SecretKey,
        own: &str,
        key: RoundKey,
        start: Start,
        manifest: DisputeRequest,
        start_env: Envelope,
        statement: Statement,
        now: u64,
    ) -> Result<(Self, Vec<Action>)> {
        let msg = StateMsg {
            statement: statement.tidy(&manifest, key.slot),
            key,
            start,
            manifest,
            start_env,
        };
        // a round its peers would refuse must not run here alone
        check_start(own, &msg)?;
        let env = Envelope::sign(secret, KIND_STATE, ROUND_PATH, &msg, now)?;
        open_state(&env)?;
        let mut facts = Facts::default();
        facts.add(&msg.manifest, msg.key.slot, own, &msg.statement);
        let evidence = SlotEvidence {
            lock_records: msg.statement.lock_records.clone(),
            slot_attestations: msg.statement.slot_attestations.clone(),
        };
        let round = Self {
            key: msg.key,
            start: msg.start,
            manifest: msg.manifest,
            statement: msg.statement,
            facts,
            evidence,
            own_env: env.clone(),
            learned: vec![],
            forwarded: false,
            decided: false,
        };
        Ok((round, vec![Action::Send(env)]))
    }

    fn learn(&mut self, env: &Envelope, signer: &str, statement: &Statement) {
        if self.take(signer, statement) {
            self.learned.push(env.clone());
        }
    }

    /// Add what `statement` shows to the facts and the evidence; whether anything was new.
    fn take(&mut self, signer: &str, statement: &Statement) -> bool {
        let (m, slot) = (&self.manifest, self.key.slot);
        let mut new = false;
        for r in &statement.lock_records {
            if self.facts.add_record(m, slot, r) {
                self.evidence.lock_records.push(r.clone());
                new = true;
            }
        }
        // twice, as in `Facts::add`
        let proofs = &statement.slot_attestations;
        for p in proofs.iter().chain(proofs) {
            if self.facts.add_proof(m, slot, p) {
                self.evidence.slot_attestations.push(p.clone());
                new = true;
            }
        }
        let commitment = Statement {
            committed_for: statement.committed_for.clone(),
            ..Statement::default()
        };
        new | self.facts.add(m, slot, signer, &commitment)
    }

    pub fn evidence(&self) -> &SlotEvidence {
        &self.evidence
    }

    pub fn own_message(&self) -> &Envelope {
        &self.own_env
    }

    pub fn key(&self) -> &RoundKey {
        &self.key
    }

    pub fn started(&self) -> &Start {
        &self.start
    }

    pub fn manifest(&self) -> &DisputeRequest {
        &self.manifest
    }

    /// Take in a message for this round's key. A message of a lower start moves this Nostracle to
    /// that start; one of a higher start is dropped.
    pub fn receive(
        &mut self,
        secret: &SecretKey,
        own_hex: &str,
        env: &Envelope,
        now: u64,
    ) -> Result<Vec<Action>> {
        ensure!(!self.decided, "the round is over");
        let own = own_hex.trim().to_lowercase();
        ensure!(env.signer != own, "a message of this Nostracle itself");
        if env.kind == KIND_FORWARD {
            let (forwarder, fwd): (String, ForwardMsg) =
                env.open_any_age(KIND_FORWARD, ROUND_PATH)?;
            ensure!(
                fwd.key == self.key && fwd.start == self.start,
                "a message of another round"
            );
            ensure!(
                now <= self.start.started_at.saturating_add(ROUND2_SECS),
                "round 2 is over"
            );
            let (signer, msg) = open_state(&fwd.message)?;
            ensure!(
                msg.key == self.key && msg.start == self.start,
                "a message of another round"
            );
            ensure!(
                quorum(&self.manifest).contains(&forwarder) && forwarder != signer,
                "a forwarded message needs the signatures of two Nostracles"
            );
            // Nothing to pass on: whoever forwarded it sent it to every honest Nostracle, or is
            // malicious and then needed an honest signer, who did.
            self.take(&signer, &msg.statement);
            return Ok(vec![]);
        }
        let (signer, msg) = open_state(env)?;
        ensure!(msg.key == self.key, "a message of another round");
        if msg.start < self.start {
            let statement = self.statement.clone();
            let (round, actions) = Self::join(secret, &own, env, |_, _| statement, now)?;
            *self = round;
            return Ok(actions);
        }
        ensure!(
            msg.start == self.start,
            "a message of a start that lost to an earlier one"
        );
        ensure!(
            now <= self.start.started_at.saturating_add(ROUND1_SECS),
            "round 1 is over"
        );
        self.learn(env, &signer, &msg.statement);
        Ok(vec![])
    }

    /// Move on with the clock: pass on what was learned once round 1 is over, and decide once
    /// round 2 is over.
    pub fn tick(&mut self, secret: &SecretKey, now: u64) -> Result<Vec<Action>> {
        let mut out = vec![];
        if self.decided {
            return Ok(out);
        }
        if !self.forwarded && now > self.start.started_at.saturating_add(ROUND1_SECS) {
            for message in &self.learned {
                let fwd = ForwardMsg {
                    key: self.key.clone(),
                    start: self.start.clone(),
                    message: message.clone(),
                };
                out.push(Action::Send(Envelope::sign(
                    secret,
                    KIND_FORWARD,
                    ROUND_PATH,
                    &fwd,
                    now,
                )?));
            }
            self.forwarded = true;
        }
        if now > self.start.started_at.saturating_add(ROUND2_SECS) {
            self.decided = true;
            out.push(Action::Decided(
                self.facts.decide(&self.manifest, self.key.reason),
            ));
        }
        Ok(out)
    }
}

/// Sign this Nostracle's word on an outcome it decided.
pub fn sign_outcome(
    secret: &SecretKey,
    key: &RoundKey,
    outcome: &RoundOutcome,
    now: u64,
) -> Result<Envelope> {
    let msg = OutcomeMsg {
        key: key.clone(),
        outcome: outcome.clone(),
    };
    Envelope::sign(secret, KIND_OUTCOME, ROUND_PATH, &msg, now)
}

/// The parts of `evidence` that show something about `slot`, as a state message would carry them,
/// and the parties it makes a `Cert_2` for.
pub fn checked_evidence(
    manifest: &DisputeRequest,
    slot: u64,
    evidence: &SlotEvidence,
) -> (SlotEvidence, Vec<String>) {
    let statement = Statement {
        lock_records: evidence.lock_records.clone(),
        slot_attestations: evidence.slot_attestations.clone(),
        committed_for: None,
    }
    .tidy(manifest, slot);
    let mut facts = Facts::default();
    facts.add(manifest, slot, "", &statement);
    let evidence = SlotEvidence {
        lock_records: statement.lock_records,
        slot_attestations: statement.slot_attestations,
    };
    (evidence, facts.certified(manifest))
}

/// Whether the slot of `evidence` has a `Cert_2` for `requester` and its prices.
pub fn evidence_backs(
    manifest: &DisputeRequest,
    slot: u64,
    requester: &str,
    evidence: &SlotEvidence,
) -> bool {
    let mut facts = Facts::default();
    let statement = Statement {
        lock_records: evidence.lock_records.clone(),
        slot_attestations: evidence.slot_attestations.clone(),
        committed_for: None,
    };
    facts.add(manifest, slot, "", &statement);
    let requester = requester.trim().to_lowercase();
    facts.certified(manifest).contains(&requester) && facts.priced(manifest)
}

/// Whether `proof` shows that `outcome` was decided for `key`: the words of two Nostracles of the
/// quorum of `manifest`, which must be the contract of `key`. One of the two is honest.
pub fn outcome_proven(
    manifest: &DisputeRequest,
    key: &RoundKey,
    outcome: &RoundOutcome,
    proof: &[Envelope],
) -> bool {
    if key.manifest_hash_hex != hex::encode(dispute::compute_manifest_hash_v6_fields(manifest))
        || key.outpoint != manifest.vtxo_outpoint.trim().to_lowercase()
    {
        return false;
    }
    let quorum = quorum(manifest);
    let signers: BTreeSet<String> = proof
        .iter()
        .filter_map(|env| {
            env.open_any_age::<OutcomeMsg>(KIND_OUTCOME, ROUND_PATH)
                .ok()
        })
        .filter(|(signer, msg)| {
            quorum.contains(signer) && msg.key == *key && msg.outcome == *outcome
        })
        .map(|(signer, _)| signer)
        .collect();
    signers.len() >= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blind::tests::{make_slot_proof, make_v6_exit_request, sk, xhex};
    use crate::blind::{manifest_view, test_lock_record};
    use crate::price::Fiat;
    use crate::storage::FileStorage;

    const OPENED: u64 = 1_795_000_200;
    const ENDS: u64 = OPENED + 42_600;
    const SLOT: u64 = OPENED + 43_200;
    const N: [u8; 3] = [0x21, 0x22, 0x23];

    /// A coin with everything that can exist for its slot.
    struct Coin {
        manifest: DisputeRequest,
        lo: String,
        hi: String,
        /// Per (Nostracle, party: 0 the lower pubkey, 1 the higher).
        records: BTreeMap<(u8, usize), String>,
        /// Per Nostracle; the third one, malicious, attested three prices.
        proofs: BTreeMap<u8, Vec<SlotAttestationProof>>,
    }

    async fn coin() -> Coin {
        let (a, _) = make_v6_exit_request("short", "EUR", 0x33, OPENED, ENDS, SLOT);
        let (b, _) = make_v6_exit_request("short", "EUR", 0x44, OPENED, ENDS, SLOT);
        let mut reqs = [a, b];
        reqs.sort_by_key(|r| r.requester_pubkey_hex.to_lowercase());
        let mut records = BTreeMap::new();
        for n in N {
            for (i, r) in reqs.iter().enumerate() {
                records.insert((n, i), test_lock_record(r, n));
            }
        }
        let mut proofs = BTreeMap::new();
        for (n, prices) in [
            (N[0], vec![60_000]),
            (N[1], vec![60_100]),
            (N[2], vec![59_900, 70_000, 80_000]),
        ] {
            let mut list = vec![];
            for p in prices {
                list.push(make_slot_proof(n, Fiat::Eur, SLOT, p).await);
            }
            proofs.insert(n, list);
        }
        Coin {
            manifest: manifest_view(&reqs[0]),
            lo: reqs[0].requester_pubkey_hex.to_lowercase(),
            hi: reqs[1].requester_pubkey_hex.to_lowercase(),
            records,
            proofs,
        }
    }

    /// A signed payout, as a dispute lock keeps it.
    fn signed() -> dispute::DisputeResponse {
        serde_json::from_value(serde_json::json!({
            "contract_id": "c", "oracle_pubkey_hex": xhex(N[0]), "currency": "EUR",
            "live_spot_price": 60_000.0, "user_payout_sats": 1, "lp_payout_sats": 1,
            "bounty_sats": 0, "accrued_fiat": 0.0, "sighash_hex": "", "signature_hex": "",
            "txid_hex": "t", "leaf_hash_hex": "",
        }))
        .unwrap()
    }

    impl Coin {
        /// N1's lock of the slot for the higher requester.
        fn lock(&self) -> blind::ExitRequestLock {
            serde_json::from_value(serde_json::json!({
                "contract_id": "c", "vtxo_outpoint": self.manifest.vtxo_outpoint,
                "manifest_hash_hex": self.key(Reason::SubQuorum).manifest_hash_hex,
                "oracle_pubkey_hex": xhex(N[0]), "requester_pubkey_hex": self.hi,
                "target_slot_epoch": SLOT, "exit_request_sig_hex": "", "locked_at": 1,
            }))
            .unwrap()
        }

        fn says(
            &self,
            locks: &[(u8, usize)],
            prices: &[(u8, usize)],
            committed_for: Option<&String>,
        ) -> Statement {
            Statement {
                lock_records: locks.iter().map(|k| self.records[k].clone()).collect(),
                slot_attestations: prices
                    .iter()
                    .map(|(n, i)| self.proofs[n][*i].clone())
                    .collect(),
                committed_for: committed_for.cloned(),
            }
        }

        fn facts(&self, by: &[(u8, Statement)]) -> Facts {
            let mut f = Facts::default();
            for (n, s) in by {
                f.add(&self.manifest, SLOT, &xhex(*n), s);
            }
            f
        }

        fn key(&self, reason: Reason) -> RoundKey {
            RoundKey {
                outpoint: self.manifest.vtxo_outpoint.trim().to_lowercase(),
                manifest_hash_hex: hex::encode(dispute::compute_manifest_hash_v6_fields(
                    &self.manifest,
                )),
                slot: SLOT,
                reason,
            }
        }

        /// A state message by `signer` in the round `initiator` started at `at`.
        fn state(
            &self,
            signer: u8,
            initiator: u8,
            at: u64,
            reason: Reason,
            statement: Statement,
        ) -> Envelope {
            let key = self.key(reason);
            let start = Start {
                started_at: at,
                initiator: xhex(initiator),
            };
            let start_env = Envelope::sign(
                &sk(initiator),
                KIND_START,
                ROUND_PATH,
                &StartMsg {
                    key: key.clone(),
                    start: start.clone(),
                },
                at,
            )
            .unwrap();
            let msg = StateMsg {
                key,
                start,
                manifest: self.manifest.clone(),
                statement,
                start_env,
            };
            Envelope::sign(&sk(signer), KIND_STATE, ROUND_PATH, &msg, at).unwrap()
        }
    }

    /// splitmix64: the same runs every time.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }
    }

    /// An honest Nostracle in the simulation.
    struct Node {
        n: u8,
        /// Its clock is this much ahead of the real time.
        ahead: u64,
        /// It ticks when the time is this, modulo `TICK_SECS`.
        phase: u64,
        statement: Statement,
        round: Option<Round>,
        outcome: Option<RoundOutcome>,
    }

    impl Node {
        fn new(n: u8, ahead: u64, statement: Statement) -> Self {
            Self {
                n,
                ahead,
                phase: 0,
                statement,
                round: None,
                outcome: None,
            }
        }

        fn sent(&mut self, actions: Vec<Action>) -> Vec<Envelope> {
            let mut out = vec![];
            for a in actions {
                match a {
                    Action::Send(e) => out.push(e),
                    Action::Decided(o) => {
                        assert!(self.outcome.is_none());
                        self.outcome = Some(o);
                    }
                }
            }
            out
        }

        fn start(&mut self, coin: &Coin, reason: Reason, t: u64) -> Vec<Envelope> {
            if self.round.is_some() {
                return vec![];
            }
            let Ok((round, actions)) = Round::start(
                &sk(self.n),
                &xhex(self.n),
                &coin.manifest,
                SLOT,
                reason,
                self.statement.clone(),
                t + self.ahead,
            ) else {
                return vec![];
            };
            self.round = Some(round);
            self.sent(actions)
        }

        fn get(&mut self, env: &Envelope, t: u64) -> Vec<Envelope> {
            let (secret, own, now) = (sk(self.n), xhex(self.n), t + self.ahead);
            let actions = match &mut self.round {
                Some(r) => r.receive(&secret, &own, env, now).unwrap_or_default(),
                None => {
                    let statement = self.statement.clone();
                    match Round::join(&secret, &own, env, |_, _| statement, now) {
                        Ok((round, actions)) => {
                            self.round = Some(round);
                            actions
                        }
                        Err(_) => vec![],
                    }
                }
            };
            self.sent(actions)
        }

        fn tick(&mut self, t: u64) -> Vec<Envelope> {
            let (secret, now) = (sk(self.n), t + self.ahead);
            if t % TICK_SECS != self.phase {
                return vec![];
            }
            let Some(r) = &mut self.round else {
                return vec![];
            };
            let actions = r.tick(&secret, now).unwrap();
            self.sent(actions)
        }
    }

    /// One run from `t0`: N1 and N2 honest, N3 sends what `attack` lists: (time, to N1 or N2,
    /// message). Every message between N1 and N2 takes `delay` seconds, at most Δ.
    #[allow(clippy::too_many_arguments)]
    fn run(
        coin: &Coin,
        nodes: &mut [Node; 2],
        starts: &[(u64, usize, Reason)],
        attack: &[(u64, usize, Envelope)],
        mut delay: impl FnMut() -> u64,
        t0: u64,
        secs: u64,
        forward_by_n3: bool,
    ) {
        let mut wire: BTreeMap<u64, Vec<(usize, Envelope)>> = BTreeMap::new();
        for (t, to, env) in attack {
            wire.entry(*t).or_default().push((*to, env.clone()));
        }
        for t in t0..=t0 + secs {
            let mut out: Vec<(usize, Envelope)> = vec![];
            for (to, env) in wire.remove(&t).unwrap_or_default() {
                for e in nodes[to].get(&env, t) {
                    out.push((to, e));
                }
            }
            for (_, who, reason) in starts.iter().filter(|(at, ..)| *at == t) {
                for e in nodes[*who].start(coin, *reason, t) {
                    out.push((*who, e));
                }
            }
            for (who, node) in nodes.iter_mut().enumerate() {
                for e in node.tick(t) {
                    out.push((who, e));
                }
            }
            for (from, e) in out {
                if forward_by_n3 && e.kind == KIND_STATE {
                    // N3 passes an honest message back, in a round-2 envelope of its own
                    let m: StateMsg = serde_json::from_str(&e.payload_json).unwrap();
                    let fwd = ForwardMsg {
                        key: m.key,
                        start: m.start,
                        message: e.clone(),
                    };
                    let f = Envelope::sign(&sk(N[2]), KIND_FORWARD, ROUND_PATH, &fwd, t).unwrap();
                    wire.entry(t + 1 + delay()).or_default().push((1 - from, f));
                }
                // at least one second, so a message is never handled before it is sent
                wire.entry(t + delay().max(1))
                    .or_default()
                    .push((1 - from, e));
            }
        }
    }

    /// The property that matters: whatever N3 sends, when, and to whom, N1 and N2 decide the same,
    /// and neither decides alone.
    #[tokio::test]
    async fn honest_nostracles_always_agree() {
        let coin = coin().await;
        let reasons = [Reason::SubQuorum, Reason::Unpriceable, Reason::Requester];
        let (mut fenced, mut kept, mut none) = (0, 0, 0);
        // `ROUND_SEEDS=2000 ROUND_FROM=60 cargo test honest_nostracles` for a longer search
        let var = |k: &str| std::env::var(k).ok().and_then(|s| s.parse::<u64>().ok());
        let (from, seeds) = (
            var("ROUND_FROM").unwrap_or(0),
            var("ROUND_SEEDS").unwrap_or(60),
        );
        for seed in from..from + seeds {
            let mut rng = Rng(seed);
            let reason = reasons[rng.below(3) as usize];
            let t0 = earliest_start(&coin.manifest, SLOT, reason) + 10;
            let random = |rng: &mut Rng, authors: &[u8]| {
                let mut locks = vec![];
                let mut prices = vec![];
                for n in authors {
                    for i in 0..2 {
                        if rng.one_in(3) {
                            locks.push((*n, i));
                        }
                    }
                    for i in 0..coin.proofs[n].len() {
                        if rng.one_in(2) {
                            prices.push((*n, i));
                        }
                    }
                }
                let c = [None, Some(&coin.lo), Some(&coin.hi)][rng.below(3) as usize];
                coin.says(&locks, &prices, c)
            };
            // the larger clock difference is ε
            let ahead = [rng.below(6), rng.below(6)];
            let mut nodes = [
                Node::new(N[0], ahead[0], random(&mut rng, &N[..1])),
                Node::new(N[1], ahead[1], random(&mut rng, &N[1..2])),
            ];
            for node in &mut nodes {
                node.phase = rng.below(TICK_SECS);
            }
            let mut starts = vec![];
            for who in 0..2 {
                if rng.one_in(3) {
                    starts.push((t0 + rng.below(80), who, reason));
                }
            }
            // N3: a few starts, each shown to either or both, at the edges of every window
            let mut attack = vec![];
            let began: Vec<u64> = (0..1 + rng.below(3)).map(|_| t0 + rng.below(60)).collect();
            for _ in 0..rng.below(9) {
                let at = began[rng.below(began.len() as u64) as usize];
                let edge = [
                    0,
                    DELTA_SECS,
                    DELTA_SECS + CLOCK_SKEW_SECS,
                    2 * DELTA_SECS + 2 * CLOCK_SKEW_SECS,
                    ROUND1_SECS,
                    ROUND2_SECS,
                ][rng.below(6) as usize];
                let t = (at + edge + rng.below(3)).saturating_sub(rng.below(8));
                let env = coin.state(N[2], N[2], at, reason, random(&mut rng, &N));
                attack.push((t.max(t0), rng.below(2) as usize, env));
            }
            let pace = rng.below(3);
            let mut delays = Rng(seed ^ 0xabcd);
            let n3_forwards = rng.one_in(2);
            run(
                &coin,
                &mut nodes,
                &starts,
                &attack,
                || match pace {
                    0 => DELTA_SECS,
                    1 => 1,
                    _ => delays.below(DELTA_SECS + 1),
                },
                t0,
                600,
                n3_forwards,
            );
            assert_eq!(
                nodes[0].outcome, nodes[1].outcome,
                "seed {seed}, {reason:?}"
            );
            match &nodes[0].outcome {
                Some(RoundOutcome::Fence) => fenced += 1,
                Some(RoundOutcome::Keep { .. }) => kept += 1,
                None => none += 1,
            }
        }
        // the runs reach every kind of end
        assert!(
            fenced > 5 && kept > 5 && none > 2,
            "fenced {fenced}, kept {kept}, none {none}"
        );
    }

    /// Evidence that N3 shows to N1 only, in the last second of round 1, reaches N2 through N1;
    /// shown in round 2 it counts for nobody.
    #[tokio::test]
    async fn evidence_at_the_last_moment_splits_nobody() {
        let coin = coin().await;
        let t0 = earliest_start(&coin.manifest, SLOT, Reason::SubQuorum);
        for (late, want) in [
            (
                0,
                RoundOutcome::Keep {
                    requester: coin.lo.clone(),
                    priced: false,
                },
            ),
            (1, RoundOutcome::Fence),
        ] {
            let mut nodes = [
                Node::new(N[0], 0, coin.says(&[(N[0], 0)], &[], None)),
                Node::new(N[1], 0, Statement::default()),
            ];
            let cert = coin.state(
                N[2],
                N[0],
                t0,
                Reason::SubQuorum,
                coin.says(&[(N[2], 0)], &[], None),
            );
            run(
                &coin,
                &mut nodes,
                &[(t0, 0, Reason::SubQuorum)],
                &[(t0 + ROUND1_SECS + late, 0, cert)],
                || DELTA_SECS,
                t0,
                400,
                false,
            );
            assert_eq!(nodes[0].outcome, Some(want.clone()));
            assert_eq!(nodes[1].outcome, Some(want));
        }
    }

    /// N3 dates a start as far ahead as N2's fast clock allows. N2 joins, and its message reaches
    /// N1, whose clock is slower, at once: N1 joins too.
    #[tokio::test]
    async fn a_start_dated_ahead_splits_nobody() {
        let coin = coin().await;
        let t0 = earliest_start(&coin.manifest, SLOT, Reason::SubQuorum) + 20;
        let mut nodes = [
            Node::new(N[0], 0, coin.says(&[(N[0], 0)], &[], None)),
            Node::new(N[1], CLOCK_SKEW_SECS, Statement::default()),
        ];
        let at = t0 + 2 * CLOCK_SKEW_SECS;
        let start = coin.state(
            N[2],
            N[2],
            at,
            Reason::SubQuorum,
            coin.says(&[(N[2], 0)], &[], None),
        );
        run(
            &coin,
            &mut nodes,
            &[],
            &[(t0, 1, start)],
            || 1,
            t0,
            400,
            false,
        );
        assert!(nodes[1].outcome.is_some());
        assert_eq!(nodes[0].outcome, nodes[1].outcome);
    }

    #[tokio::test]
    async fn a_round_starts_only_in_time_and_only_by_its_initiator() {
        let coin = coin().await;
        let join = |env: &Envelope, now: u64| {
            Round::join(
                &sk(N[0]),
                &xhex(N[0]),
                env,
                |_, _| Statement::default(),
                now,
            )
            .map(|_| ())
        };
        let t0 = earliest_start(&coin.manifest, SLOT, Reason::SubQuorum);
        let by = |signer, initiator, at, reason| {
            coin.state(signer, initiator, at, reason, Statement::default())
        };
        let own = by(N[2], N[2], t0, Reason::SubQuorum);
        assert!(join(&own, t0).is_ok());
        assert!(join(&own, t0 + DELTA_SECS + CLOCK_SKEW_SECS).is_ok());
        assert!(join(&own, t0 + DELTA_SECS + CLOCK_SKEW_SECS + 1).is_err());
        // not dated in the future
        assert!(join(&own, t0 - CLOCK_SKEW_SECS - 1).is_err());
        // once N2 joined it, longer
        let passed = by(N[1], N[2], t0, Reason::SubQuorum);
        let limit = t0 + 2 * DELTA_SECS + 2 * CLOCK_SKEW_SECS;
        assert!(join(&passed, limit).is_ok());
        assert!(join(&passed, limit + 1).is_err());
        // too early for the slot, also for its own start
        let early = t0 - CLOCK_SKEW_SECS - 1;
        assert!(join(&by(N[2], N[2], early, Reason::SubQuorum), early).is_err());
        assert!(join(&by(N[2], N[2], t0, Reason::Unpriceable), t0).is_err());
        assert!(Round::start(
            &sk(N[0]),
            &xhex(N[0]),
            &coin.manifest,
            SLOT,
            Reason::Unpriceable,
            Statement::default(),
            t0
        )
        .is_err());
        // a `requester` round must show two certified requesters and the prices
        assert!(join(&by(N[2], N[2], t0, Reason::Requester), t0).is_err());
        // an initiator that never signed this start, and an outsider
        let mut msg: StateMsg = serde_json::from_str(&own.payload_json).unwrap();
        msg.start.started_at += 1;
        let forged = Envelope::sign(&sk(N[2]), KIND_STATE, ROUND_PATH, &msg, t0).unwrap();
        assert!(join(&forged, t0).is_err());
        assert!(join(&by(0x55, N[2], t0, Reason::SubQuorum), t0).is_err());
        // terms that the parties did not sign
        let mut msg: StateMsg = serde_json::from_str(&own.payload_json).unwrap();
        msg.manifest.notional_fiat += 1.0;
        let forged = Envelope::sign(&sk(N[2]), KIND_STATE, ROUND_PATH, &msg, t0).unwrap();
        assert!(join(&forged, t0).is_err());
    }

    #[tokio::test]
    async fn the_outcome_follows_the_facts() {
        let coin = coin().await;
        let decide = |by: &[(u8, Statement)], reason| coin.facts(by).decide(&coin.manifest, reason);
        let keep = |r: &String, priced| RoundOutcome::Keep {
            requester: r.clone(),
            priced,
        };
        let (n1, n2, n3) = (N[0], N[1], N[2]);

        // locks of two Nostracles, known to different ones, make a `Cert_2` together
        let split = [
            (n1, coin.says(&[(n1, 1)], &[], None)),
            (n3, coin.says(&[(n3, 1)], &[], None)),
        ];
        assert_eq!(decide(&split[..1], Reason::SubQuorum), RoundOutcome::Fence);
        assert_eq!(decide(&split, Reason::SubQuorum), keep(&coin.hi, false));
        // locked but not priced: an `unpriceable` round still fences it
        assert_eq!(decide(&split, Reason::Unpriceable), RoundOutcome::Fence);
        // both honest ones priced it, though neither had the other's price
        let priced = [
            (n1, coin.says(&[(n1, 1), (n3, 1)], &[(n1, 0)], None)),
            (n2, coin.says(&[], &[(n2, 0)], None)),
        ];
        assert_eq!(decide(&priced, Reason::Unpriceable), keep(&coin.hi, true));
        // two prices that disagree price nothing
        let apart = [(
            n1,
            coin.says(&[(n1, 1), (n3, 1)], &[(n1, 0), (n3, 1)], None),
        )];
        assert_eq!(decide(&apart, Reason::Unpriceable), RoundOutcome::Fence);
        // nor do more of them by one Nostracle: no price set could ever sign the slot, and a
        // kept slot never gives way (Antigravity's review of PR 44)
        let junk = [(
            n1,
            coin.says(&[(n1, 1), (n3, 1)], &[(n1, 0), (n3, 1), (n3, 2)], None),
        )];
        assert_eq!(decide(&junk, Reason::Unpriceable), RoundOutcome::Fence);
        // but junk cannot hide the price that did sign it, in whatever order it comes
        for order in [[0, 1, 2], [1, 0, 2], [2, 1, 0]] {
            let mut prices: Vec<(u8, usize)> = order.iter().map(|i| (n3, *i)).collect();
            prices.push((n1, 0));
            let hidden = [(n1, coin.says(&[(n1, 1), (n3, 1)], &prices, None))];
            assert_eq!(decide(&hidden, Reason::Unpriceable), keep(&coin.hi, true));
            assert_eq!(
                hidden[0]
                    .1
                    .tidy(&coin.manifest, SLOT)
                    .slot_attestations
                    .len(),
                if order[0] == 0 { 2 } else { 3 }
            );
        }

        // Crossed `sign-intent`s: N1 is committed to one party, N2 to the other, and N3 takes
        // either side or both. One outcome each time.
        let both = [(n1, 0), (n3, 0), (n2, 1), (n3, 1)];
        let prices = [(n1, 0), (n2, 0), (n3, 0)];
        let says = |c: Option<&String>| coin.says(&both, &prices, c);
        let crossed = |n3_says: &[&String]| {
            let mut by = vec![(n1, says(Some(&coin.hi))), (n2, says(Some(&coin.lo)))];
            by.extend(n3_says.iter().map(|r| (n3, says(Some(r)))));
            decide(&by, Reason::Requester)
        };
        assert_eq!(crossed(&[]), keep(&coin.lo, true));
        assert_eq!(crossed(&[&coin.hi]), keep(&coin.hi, true));
        assert_eq!(crossed(&[&coin.lo, &coin.hi]), keep(&coin.lo, true));
        // Signed for the higher one, so both honest ones are committed to it: N3 cannot turn it.
        let signed = [
            (n1, says(Some(&coin.hi))),
            (n2, says(Some(&coin.hi))),
            (n3, says(Some(&coin.lo))),
            (n3, says(Some(&coin.hi))),
        ];
        for reason in [Reason::Requester, Reason::SubQuorum, Reason::Unpriceable] {
            assert_eq!(decide(&signed, reason), keep(&coin.hi, true));
        }
    }

    /// The largest honest statement, with N3's parts as large as they may be, still fits.
    #[tokio::test]
    async fn a_malicious_nostracle_cannot_make_an_honest_statement_too_large() {
        use nostr_sdk::{EventBuilder, JsonUtil, Keys, Kind};
        let coin = coin().await;
        let keys = Keys::parse(&hex::encode(sk(N[2]).secret_bytes())).unwrap();
        // N3's own record and proof, padded
        let pad = |json: &str, size: usize| {
            let v: serde_json::Value = serde_json::from_str(json).unwrap();
            let body = v["content"].as_str().unwrap();
            let kind = Kind::Custom(v["kind"].as_u64().unwrap() as u16);
            let content = format!("{body}{}", "\n".repeat(size));
            EventBuilder::new(kind, content)
                .sign_with_keys(&keys)
                .unwrap()
                .as_json()
        };
        let small = coin.says(
            &[(N[0], 0), (N[1], 0), (N[0], 1), (N[1], 1)],
            &[(N[0], 0), (N[1], 0)],
            Some(&coin.lo),
        );
        let mut big = small.clone();
        for i in 0..2 {
            let r = &coin.records[&(N[2], i)];
            big.lock_records.push(pad(r, 1_000)); // fits: counts
            for _ in 0..50 {
                big.lock_records.push(pad(r, MAX_RECORD_BYTES)); // too large: skipped
            }
        }
        big.slot_attestations.extend(coin.proofs[&N[2]].clone());
        let tidy = big.tidy(&coin.manifest, SLOT);
        assert_eq!(tidy.lock_records.len(), 6);
        // N1 and N2 agree, so one price of N3 is enough
        assert_eq!(tidy.slot_attestations.len(), 3);
        let largest_proof = coin.proofs[&N[0]][0].announcement_event_json.len()
            + coin.proofs[&N[0]][0].attestation_event_json.len();
        assert!(largest_proof < MAX_PROOF_BYTES / 2, "{largest_proof}");
        let t0 = earliest_start(&coin.manifest, SLOT, Reason::SubQuorum);
        let (_, actions) = Round::start(
            &sk(N[0]),
            &xhex(N[0]),
            &coin.manifest,
            SLOT,
            Reason::SubQuorum,
            big,
            t0,
        )
        .unwrap();
        let [Action::Send(env)] = &actions[..] else {
            panic!("one message")
        };
        // room for two proofs and two records of N3 at their limits, JSON escapes included
        let room = 2 * 2 * (MAX_PROOF_BYTES + MAX_RECORD_BYTES);
        let room = room + MAX_TERMS_BYTES;
        assert!(
            env.payload_json.len() + room < MAX_STATE_BYTES,
            "{}",
            env.payload_json.len()
        );

        // N3 starts a round and fills the contract it shows, in fields the manifest hash does not
        // cover: N1, with a `Cert_2`, joins like N2, with nothing (Antigravity's review of PR 44).
        type Fill = fn(&mut DisputeRequest, String);
        let fills: [(Fill, usize, bool); 4] = [
            (|m, s| m.raw_tx_hex = s, 180_000, true),
            (|m, s| m.final_ark_tx_b64 = s, 180_000, true),
            (|m, s| m.lock_records = vec![s], 180_000, true),
            // left in the terms: the same limit for both
            (|m, s| m.dispute_script_hex = s, 180_000, false),
        ];
        for (fill, size, joins) in fills {
            let nothing = Statement::default();
            let env = coin.state(N[2], N[2], t0, Reason::SubQuorum, nothing.clone());
            let mut msg: StateMsg = serde_json::from_str(&env.payload_json).unwrap();
            fill(&mut msg.manifest, "a".repeat(size));
            let env = Envelope::sign(&sk(N[2]), KIND_STATE, ROUND_PATH, &msg, t0).unwrap();
            let join = |n: u8, s: &Statement| {
                Round::join(&sk(n), &xhex(n), &env, |_, _| s.clone(), t0 + 1)
            };
            assert_eq!(join(N[0], &small).is_ok(), joins);
            assert_eq!(join(N[1], &nothing).is_ok(), joins);
        }
    }

    #[tokio::test]
    async fn an_outcome_is_stored_once_and_proven_by_two() {
        let coin = coin().await;
        let dir = tempfile::tempdir().unwrap();
        let st = FileStorage::open(dir.path().join("db.json")).unwrap();
        let out = coin.manifest.vtxo_outpoint.clone();
        let key = coin.key(Reason::SubQuorum);
        let keep = |r: &String, priced| RoundOutcome::Keep {
            requester: r.clone(),
            priced,
        };

        // kept without prices: not committed, so an `unpriceable` round can still fence it
        st.apply_round(&key, &keep(&coin.lo, false), &SlotEvidence::default())
            .unwrap();
        assert!(!st.is_committed(&out, SLOT));
        assert!(st
            .apply_round(&key, &RoundOutcome::Fence, &SlotEvidence::default())
            .is_err());
        assert!(!st.is_fenced(&out, SLOT));
        let gone = coin.key(Reason::Unpriceable);
        st.apply_round(&gone, &RoundOutcome::Fence, &SlotEvidence::default())
            .unwrap();
        assert!(st.is_fenced(&out, SLOT));
        assert!(st.commit_slot(&out, SLOT, &coin.lo).is_err());

        // a `requester` round moves a commitment that nobody signed
        let st2 = FileStorage::open(dir.path().join("db2.json")).unwrap();
        st2.commit_slot(&out, SLOT, &coin.hi).unwrap();
        st2.apply_round(
            &coin.key(Reason::Requester),
            &keep(&coin.lo, true),
            &SlotEvidence::default(),
        )
        .unwrap();
        assert_eq!(st2.committed_requester(&out, SLOT), Some(coin.lo.clone()));
        assert!(st2
            .apply_round(&key, &RoundOutcome::Fence, &SlotEvidence::default())
            .is_err());

        // signed: neither fenced nor turned to the other requester
        let st3 = FileStorage::open(dir.path().join("db3.json")).unwrap();
        st3.record_exit_lock(&out, coin.lock()).unwrap();
        st3.record_dispute_lock(&out, signed()).unwrap();
        assert!(st3
            .apply_round(&gone, &RoundOutcome::Fence, &SlotEvidence::default())
            .is_err());
        assert!(st3
            .apply_round(&key, &keep(&coin.lo, true), &SlotEvidence::default())
            .is_err());
        assert!(st3
            .apply_round(&key, &keep(&coin.lo, false), &SlotEvidence::default())
            .is_err());
        assert!(st3.rounds_for(&out).is_empty());
        st3.apply_round(&key, &keep(&coin.hi, true), &SlotEvidence::default())
            .unwrap();

        // one word is no proof, two of one Nostracle neither, an outsider's does not count
        let fence = RoundOutcome::Fence;
        let word = |n: u8, o: &RoundOutcome| sign_outcome(&sk(n), &gone, o, SLOT).unwrap();
        let proven = |p: &[Envelope]| outcome_proven(&coin.manifest, &gone, &fence, p);
        assert!(!proven(&[word(N[2], &fence)]));
        assert!(!proven(&[word(N[2], &fence), word(N[2], &fence)]));
        assert!(!proven(&[word(N[2], &fence), word(0x55, &fence)]));
        assert!(!proven(&[
            word(N[2], &fence),
            word(N[0], &keep(&coin.lo, true))
        ]));
        assert!(proven(&[word(N[2], &fence), word(N[0], &fence)]));
        st.add_round_proof(&gone, word(N[0], &fence)).unwrap();
        st.add_round_proof(&gone, word(N[0], &fence)).unwrap();
        st.add_round_proof(&gone, word(N[1], &fence)).unwrap();
        // all of it survives a restart
        let again = FileStorage::open(dir.path().join("db.json")).unwrap();
        let rounds = again.rounds_for(&out);
        assert_eq!(rounds.len(), 2);
        assert!(proven(&rounds[1].proof));
        assert!(again.is_fenced(&out, SLOT));
    }

    /// A commitment or fence that could not be written is not there in memory either: otherwise
    /// a retry would count on it and a restart would forget it.
    #[tokio::test]
    async fn a_failed_write_leaves_nothing_behind() {
        let coin = coin().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.json");
        let st = FileStorage::open(&path).unwrap();
        let out = coin.manifest.vtxo_outpoint.clone();
        // the temporary file cannot be created where a directory stands
        let block = path.with_extension("json.tmp");
        std::fs::create_dir(&block).unwrap();
        assert!(st.commit_slot(&out, SLOT, &coin.lo).is_err());
        assert!(st.commit_slot(&out, SLOT, &coin.lo).is_err());
        assert!(!st.is_committed(&out, SLOT));
        assert_eq!(st.committed_requester(&out, SLOT), None);
        assert!(st.fence_slot(&out, SLOT).is_err());
        assert!(!st.is_fenced(&out, SLOT));
        assert!(st
            .apply_round(
                &coin.key(Reason::SubQuorum),
                &RoundOutcome::Fence,
                &SlotEvidence::default()
            )
            .is_err());
        assert!(st.rounds_for(&out).is_empty());
        // twice: a retry must not find what was never written
        for _ in 0..2 {
            assert!(st.record_exit_lock(&out, coin.lock()).is_err());
            assert!(st.record_dispute_lock(&out, signed()).is_err());
            assert!(st.replace_dispute_lock(&out, signed()).is_err());
            assert!(st.freeze_slot("k", coin.proofs[&N[0]].clone()).is_err());
            assert!(st
                .keep_coin_record(&out, &coin.manifest, "8882|1|a", "{}")
                .is_err());
        }
        assert!(st.get_exit_lock(&out).is_none());
        assert!(st.get_dispute_lock(&out).is_none());
        assert!(st.get_frozen_slot("k").is_none());
        assert!(st.coin_records(&out).is_none());
        std::fs::remove_dir(&block).unwrap();
        st.commit_slot(&out, SLOT, &coin.lo).unwrap();
        assert!(FileStorage::open(&path).unwrap().is_committed(&out, SLOT));
    }
}
