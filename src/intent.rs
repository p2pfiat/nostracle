//! Build step 3, part C2 (`drafts/part-c-design.md`, 3.2 and 3.3): a Nostracle tells its peers
//! before it signs a slot (`sign-intent`, B1), and reads their coin views before it locks (B0).
//!
//! Peer calls never run in the main loop. The first request to sign a slot starts the
//! `sign-intent` in its own task and is refused with "retry"; a retry once the peers answered
//! (or Δ passed) is signed or refused on their answers. The views for B0 are fetched the same
//! way and used once they arrive; B1 catches what B0 misses.
//!
//! Part C3b: while a round runs on a slot (`crate::rounds`), nothing is promised or signed for it.

use crate::blind::{self, SlotAttestationProof};
use crate::dispute::DisputeRequest;
use crate::peer_api::{self, CoinView, Envelope, SlotView};
use crate::rounds::{self, Me, Outgoing, Rounds};
use crate::storage::{FileStorage, SlotEvidence, StoredRound};
use anyhow::{ensure, Context, Result};
use kormir::bitcoin::secp256k1::SecretKey;
use nostr_sdk::{Alphabet, Client, Event, Filter, JsonUtil, Kind, PublicKey, SingleLetterTag};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The path of the `sign-intent` call.
pub const SIGN_INTENT_PATH: &str = "/v1/sign-intent";
/// How long `Outcome::Sign` is reused before the peers are asked again.
pub const OUTCOME_TTL_SECS: u64 = 600;
/// The same for a reason not to sign: a round may take it away.
pub const REFUSAL_TTL_SECS: u64 = 60;
/// Coins a Nostracle catches up on at the same time by itself; requests may add some.
const CATCH_UP_AT_ONCE: usize = 8;
/// How long what the peers showed of a slot's prices is kept after they were asked. Long: a peer
/// that stays silent must not hold up the same slot again.
pub const PRICE_KEEP_SECS: u64 = 86_400;
/// The most slots it is kept for.
const PRICE_SLOTS: usize = 512;
/// This long after a read ended, a peer without a price of its own is asked again.
const PRICE_RETRY_SECS: u64 = 300;
/// Slots whose prices are read from the peers at the same time. Asking again may use half of them,
/// so it never keeps out a slot that waits for its first answer.
const PRICE_READS: usize = 16;
/// How long it waits for its own answer through Tor.
const REACH_SECS: u64 = 10;
/// How long a peer's coin view counts for B0.
pub const VIEW_TTL_SECS: u64 = 600;
/// How long a peer's address is reused before it is looked up again.
pub const ADDRESS_TTL_SECS: u64 = 3_600;

/// B1: what a Nostracle tells its peers before it signs `slot` of a coin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignIntent {
    /// The contract terms both parties signed, with the `Cert_2` (`lock_records`, the sender's
    /// own record among them) and the slot's attestations (`slot_attestations`).
    pub manifest: DisputeRequest,
    pub slot: u64,
    /// The party whose request the slot was locked for.
    pub requester: String,
    pub created_at: u64,
}

/// A peer's answer to a `sign-intent` (design 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    /// It marked the slot committed: it never fences it.
    Ok,
    /// It holds an earlier slot that is not fenced, or a certified lock on the slot for a lower
    /// requester pubkey; `lock_records` carries its record of that lock.
    Earlier,
    /// It fenced the slot. Counts only when `rounds` proves it with the words of two Nostracles.
    Fenced,
    /// A round runs on the slot; `round` carries its message in it.
    InRound,
    /// It is committed to another slot of the coin, or to the other requester on this one;
    /// `conflict` says to what, with the evidence.
    Conflict,
    /// The intent did not check out.
    Invalid,
}

/// The answer, bound to the intent it answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentAnswer {
    pub outpoint: String,
    pub manifest_hash_hex: String,
    pub slot: u64,
    pub requester: String,
    pub created_at: u64,
    pub status: IntentStatus,
    #[serde(default)]
    pub reason: String,
    /// For `earlier`: the answerer's signed `kind: 8882` record of the earlier lock.
    #[serde(default)]
    pub lock_records: Vec<String>,
    #[serde(default)]
    pub rounds: Vec<StoredRound>,
    #[serde(default)]
    pub round: Option<Envelope>,
    #[serde(default)]
    pub conflict: Option<Commitment>,
}

/// What a Nostracle is committed to, with the `Cert_2` and prices that allowed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment {
    pub slot: u64,
    pub requester: String,
    pub evidence: SlotEvidence,
}

fn manifest_hash(req: &DisputeRequest) -> String {
    hex::encode(crate::dispute::compute_manifest_hash_v6_fields(req))
}

impl IntentAnswer {
    fn to(intent: &SignIntent, status: IntentStatus, reason: impl Into<String>) -> Self {
        Self {
            outpoint: intent.manifest.vtxo_outpoint.trim().to_lowercase(),
            manifest_hash_hex: manifest_hash(&intent.manifest),
            slot: intent.slot,
            requester: intent.requester.trim().to_lowercase(),
            created_at: intent.created_at,
            status,
            reason: reason.into(),
            lock_records: vec![],
            rounds: vec![],
            round: None,
            conflict: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn to_test(intent: &SignIntent, status: IntentStatus) -> Self {
        Self::to(intent, status, "")
    }

    /// Whether this answers `intent`.
    pub fn answers(&self, intent: &SignIntent) -> bool {
        self.outpoint == intent.manifest.vtxo_outpoint.trim().to_lowercase()
            && self.manifest_hash_hex == manifest_hash(&intent.manifest)
            && self.slot == intent.slot
            && self.requester == intent.requester.trim().to_lowercase()
            && self.created_at == intent.created_at
    }
}

/// `json` as `peer`'s own signed `kind: 8882` record of a lock on `req`'s coin: its (slot,
/// requester), or `None`.
pub fn peer_lock_record(req: &DisputeRequest, peer: &str, json: &str) -> Option<(u64, String)> {
    let ev = Event::from_json(json).ok()?;
    if ev.kind != Kind::Custom(blind::KIND_EXIT_REQUEST)
        || ev.pubkey.to_hex() != peer.trim().to_lowercase()
        || ev.verify().is_err()
    {
        return None;
    }
    blind::lock_record_of(req, peer, &ev.content)
}

/// Whether `intent` from `sender_hex` is backed: valid terms, a quorum sender other than
/// `own_hex`, the sender's own lock record and a `Cert_2` for (slot, requester), and
/// attestations that price the slot. The same test as for a peer's signature
/// (`blind::peer_signed_slot`), on the records it carries only (design 3.5).
pub fn check_intent(intent: &SignIntent, sender_hex: &str, own_hex: &str) -> Result<()> {
    let req = &intent.manifest;
    ensure!(req.manifest_version >= 6, "not a blind-oracle contract");
    crate::dispute::verify_manifest_signatures(req)?;
    let quorum: Vec<String> = req
        .oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect();
    let sender = sender_hex.trim().to_lowercase();
    let own = own_hex.trim().to_lowercase();
    ensure!(sender != own, "an intent from this Nostracle itself");
    ensure!(
        quorum.contains(&sender) && quorum.contains(&own),
        "sender or receiver is not in the coin's quorum"
    );
    check_evidence(intent, &sender)
}

/// The part of `check_intent` about the slot: `sender_hex`'s own lock record and a `Cert_2` for
/// (slot, requester), and attestations that price the slot. The sender runs it on its own intent
/// first, so it never asks its peers about a slot it could not sign.
pub fn check_evidence(intent: &SignIntent, sender_hex: &str) -> Result<()> {
    let req = &intent.manifest;
    let sender = sender_hex.trim().to_lowercase();
    let requester = intent.requester.trim().to_lowercase();
    ensure!(
        [&req.user_pubkey_hex, &req.lp_pubkey_hex]
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(&requester)),
        "the requester is not a party of the contract"
    );
    let lock = (intent.slot, requester);
    let holders = blind::lock_holders(req, "", &req.lock_records);
    ensure!(
        holders.get(&sender).is_some_and(|l| l.contains(&lock)),
        "the sender's own lock record for the slot is missing"
    );
    let need = blind::cert_size(req.oracle_quorum_threshold);
    ensure!(
        holders.values().filter(|l| l.contains(&lock)).count() >= need,
        "no Cert_2 for the slot"
    );
    blind::verify_slot_median_price(
        &req.currency,
        intent.slot,
        &req.oracle_pubkeys_hex,
        req.oracle_quorum_threshold,
        &req.slot_attestations,
        "",
        None,
        intent.slot.saturating_add(blind::SLOT_GRACE_SECS),
    )
    .context("the attestations do not price the slot")?;
    Ok(())
}

/// The manifest hash of the contract this Nostracle locked `outpoint` for, if it knows the coin.
pub(crate) fn known_manifest_hash(storage: &FileStorage, outpoint: &str) -> Option<String> {
    if let Some(lock) = storage.get_exit_lock(outpoint) {
        return Some(lock.manifest_hash_hex.trim().to_lowercase());
    }
    storage
        .coin_records(outpoint)
        .map(|c| manifest_hash(&c.manifest))
}

/// Whether `manifest` is the contract this Nostracle locked its coin for.
pub fn knows_contract(storage: &FileStorage, manifest: &DisputeRequest) -> bool {
    known_manifest_hash(storage, &manifest.vtxo_outpoint)
        .is_some_and(|h| h == manifest_hash(manifest))
}

/// The receiver's side of B1.
///
/// It answers only for a coin it locked itself, and only for the contract it locked it for:
/// the terms, and with them the quorum, are then the ones it checked when it locked, not ones a
/// caller made up with keys of its own (Antigravity's review of PR 43). An unknown coin gets
/// `invalid` and nothing is written.
///
/// An `earlier` answer carries this Nostracle's stored record of that lock
/// (`FileStorage::coin_record` under `8882|slot|requester`). For a lower requester on the same
/// slot it answers `earlier` only when that lock has a `Cert_2` in the intent's records with its
/// own, the same test the sender makes in `decide`; otherwise it commits the slot.
///
/// `rounds`: the rounds running here. Nothing is promised for a slot while one runs on it.
pub fn answer_intent(
    storage: &FileStorage,
    rounds: &Rounds,
    intent: &SignIntent,
    sender_hex: &str,
    own_hex: &str,
) -> IntentAnswer {
    let outpoint = intent.manifest.vtxo_outpoint.trim().to_lowercase();
    match known_manifest_hash(storage, &outpoint) {
        None => {
            return IntentAnswer::to(intent, IntentStatus::Invalid, "an unknown coin here");
        }
        Some(h) if h != manifest_hash(&intent.manifest) => {
            return IntentAnswer::to(
                intent,
                IntentStatus::Invalid,
                "another contract than the one locked here",
            );
        }
        Some(_) => {}
    }
    if let Err(e) = check_intent(intent, sender_hex, own_hex) {
        return IntentAnswer::to(intent, IntentStatus::Invalid, format!("{e:#}"));
    }
    if let Some(env) = rounds.running(&outpoint, intent.slot) {
        let mut answer = IntentAnswer::to(intent, IntentStatus::InRound, "a round runs on it");
        answer.round = Some(env);
        return answer;
    }
    if let Some(claim) = storage.doubt_on(&outpoint, intent.slot) {
        // one word: the sender counts it only together with another
        let reason = "a peer says it was fenced while this Nostracle was away";
        let mut answer = IntentAnswer::to(intent, IntentStatus::Fenced, reason);
        answer.rounds = vec![claim];
        return answer;
    }
    let proven = rounds::proven_fences(storage, &intent.manifest, intent.slot);
    if !proven.is_empty() {
        let mut answer = IntentAnswer::to(intent, IntentStatus::Fenced, "a round fenced the slot");
        answer.rounds = proven;
        return answer;
    }
    if let Some(lock) = storage.get_exit_lock(&outpoint) {
        let requester = intent.requester.trim().to_lowercase();
        let holder = lock.requester_pubkey_hex.trim().to_lowercase();
        // the key `Service::publish_exit_request` keeps its own record under
        let key = format!(
            "8882|{}|{}",
            lock.target_slot_epoch, lock.requester_pubkey_hex
        );
        let own_record = storage.coin_record(&outpoint, &key);
        let earlier_slot = lock.target_slot_epoch < intent.slot
            && !storage.is_fenced(&outpoint, lock.target_slot_epoch);
        // a promise already made for this very intent stands
        let promised = storage.commitment(&outpoint) == Some((intent.slot, requester.clone()));
        let lower_on_slot = lock.target_slot_epoch == intent.slot
            && holder < requester
            && !promised
            && own_record.as_ref().is_some_and(|own| {
                let mut records = intent.manifest.lock_records.clone();
                records.push(own.clone());
                certified(&intent.manifest, intent.slot, &holder, &records)
            });
        if earlier_slot || lower_on_slot {
            let mut answer = IntentAnswer::to(
                intent,
                IntentStatus::Earlier,
                format!("holds slot {} for {holder}", lock.target_slot_epoch),
            );
            answer.lock_records = own_record.into_iter().collect();
            return answer;
        }
    }
    // Committed for the intent's requester: this Nostracle may still join that lock (P4), and
    // moves to another only by a round.
    let evidence = SlotEvidence::of(&intent.manifest);
    match storage.commit_slot_on(&outpoint, intent.slot, &intent.requester, &evidence) {
        Ok(()) => IntentAnswer::to(intent, IntentStatus::Ok, ""),
        Err(e) => {
            let other = storage
                .commitment(&outpoint)
                .filter(|c| *c != (intent.slot, intent.requester.trim().to_lowercase()));
            let Some((slot, requester)) = other else {
                // fenced here alone (it joined an earlier slot), or the write failed
                return IntentAnswer::to(intent, IntentStatus::Fenced, format!("{e:#}"));
            };
            let mut answer = IntentAnswer::to(intent, IntentStatus::Conflict, format!("{e:#}"));
            answer.conflict = Some(Commitment {
                evidence: storage.evidence_for(&outpoint, slot),
                slot,
                requester,
            });
            answer
        }
    }
}

/// Whether `records` hold a `Cert_2` for (slot, requester) of `req`'s coin.
fn certified(req: &DisputeRequest, slot: u64, requester: &str, records: &[String]) -> bool {
    blind::cert_peers(req, slot, requester, "", records).len()
        >= blind::cert_size(req.oracle_quorum_threshold)
}

/// What the sender makes of its peers' answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Sign: no peer showed a reason not to.
    Sign,
    /// Do not sign: a peer holds an earlier slot (or a lower requester on this slot) that its
    /// record backs. `records`: for a lower requester, the `Cert_2` of its lock.
    Earlier {
        slot: u64,
        requester: String,
        records: Vec<String>,
    },
    /// Do not sign: the Nostracles fenced the slot, as two of them say.
    Fenced { round: Box<StoredRound> },
    /// Do not sign: a peer is committed to another slot or requester. A round settles it.
    Conflict(Box<Commitment>),
    /// Not yet: a round runs on the slot.
    Wait,
}

/// The sender's side of B1: decide on the answers it got (`(peer, answer)`, already opened and
/// bound to `intent`). `known_records` are lock records the sender knows besides the intent's
/// own (for a lower requester on the same slot, which counts only with a full `Cert_2`).
///
/// What a round settled is no reason any more, or one malicious Nostracle could show it for ever
/// (Antigravity's review of PR 45): a later slot once a round kept this one with its prices, and
/// the other requester once a `requester` round picked this one.
pub fn decide(
    intent: &SignIntent,
    answers: &[(String, IntentAnswer)],
    known_records: &[String],
    storage: &FileStorage,
) -> Outcome {
    let req = &intent.manifest;
    let outpoint = req.vtxo_outpoint.trim().to_lowercase();
    // on the grid, within the contract, and not fenced here (design 3.3)
    let possible = |slot: u64| {
        req.slot_interval_secs > 0
            && slot.is_multiple_of(req.slot_interval_secs)
            && slot >= req.opened_at
            && !storage.is_fenced(&outpoint, slot)
    };
    let own = (intent.slot, intent.requester.trim().to_lowercase());
    let kept = storage.kept_with_prices(&outpoint, own.0);
    let picked = storage.picked_requester(&outpoint, own.0).as_ref() == Some(&own.1);
    let settled = |slot: u64| (slot > own.0 && kept) || (slot == own.0 && picked);
    let mut earlier_lock = None;
    let mut conflict = None;
    for (peer, a) in answers {
        match a.status {
            // `in_round`: the caller joined the round if it is real (`PeerCalls::run_intent`)
            IntentStatus::Ok | IntentStatus::Invalid | IntentStatus::InRound => {}
            // without a proof, one malicious Nostracle could stop every signature
            IntentStatus::Fenced => {
                let proof = a
                    .rounds
                    .iter()
                    .find(|r| rounds::shows_fence(req, intent.slot, r));
                if let Some(r) = proof {
                    return Outcome::Fenced {
                        round: Box::new(r.clone()),
                    };
                }
            }
            IntentStatus::Conflict => {
                if let Some(c) = a.conflict.as_ref().filter(|c| {
                    possible(c.slot)
                        && !settled(c.slot)
                        && (c.slot, c.requester.trim().to_lowercase()) != own
                        && crate::round::evidence_backs(req, c.slot, &c.requester, &c.evidence)
                }) {
                    conflict = Some(Outcome::Conflict(Box::new(c.clone())));
                }
            }
            IntentStatus::Earlier => {
                // the answerer's own record must back the lock it names
                let backed = a
                    .lock_records
                    .iter()
                    .find_map(|json| peer_lock_record(req, peer, json));
                let Some((slot, holder)) = backed else {
                    continue;
                };
                if !possible(slot) || settled(slot) {
                    continue;
                }
                let earlier = slot < intent.slot;
                let mut records = a.lock_records.clone();
                records.extend(known_records.iter().cloned());
                records.extend(req.lock_records.iter().cloned());
                let lower_on_slot = slot == intent.slot
                    && holder < own.1
                    && certified(req, slot, &holder, &records);
                if earlier || lower_on_slot {
                    earlier_lock = Some(Outcome::Earlier {
                        slot,
                        requester: holder,
                        records: if earlier { vec![] } else { records },
                    });
                }
            }
        }
    }
    earlier_lock.or(conflict).unwrap_or(Outcome::Sign)
}

/// Commit the slot before an `Outcome::Sign` is used. `None`: the commit failed, so there is no
/// outcome and nothing may be signed. The slot may meanwhile have been fenced, or committed for
/// the other requester by a peer's intent that crossed this one.
pub fn settle_outcome(
    storage: &FileStorage,
    intent: &SignIntent,
    outcome: Outcome,
) -> Option<Outcome> {
    if outcome == Outcome::Sign {
        if let Err(e) = storage.commit_slot_on(
            &intent.manifest.vtxo_outpoint,
            intent.slot,
            &intent.requester,
            &SlotEvidence::of(&intent.manifest),
        ) {
            log::warn!("sign-intent: not signing: {e:#}");
            return None;
        }
    }
    Some(outcome)
}

/// The state the peer calls share between the main loop and their tasks.
#[derive(Clone, Default)]
pub struct PeerCalls {
    inner: Arc<Mutex<PeerCallsInner>>,
}

#[derive(Default)]
struct PeerCallsInner {
    /// B1 per `outpoint|slot|requester`: `None` while the peers are asked.
    intents: HashMap<String, (u64, Option<Outcome>)>,
    /// B0 per (outpoint, peer): its coin view and when it was fetched.
    views: HashMap<(String, String), (u64, CoinView)>,
    /// Peer addresses and when they were found.
    addresses: HashMap<String, (u64, String)>,
    /// B0 fetches running, per outpoint.
    fetching: HashMap<String, u64>,
    /// Catching up, per outpoint: since when, and whether this Nostracle knew the coin.
    catching_up: HashMap<String, (u64, bool)>,
    /// When it last tried to, per outpoint.
    tried: HashMap<String, u64>,
    /// P1: the peers' prices, per `blind::frozen_slot_key`.
    prices: HashMap<String, SlotPrices>,
}

/// What the peers showed of a slot's prices.
#[derive(Default)]
struct SlotPrices {
    /// The peers are being asked.
    running: bool,
    /// When the last read ended.
    asked_at: Option<u64>,
    /// A read that began after the grace ended: they answered, or had Δ to do so. An earlier one
    /// says nothing about a price that was shown late in the grace.
    asked_after_grace: bool,
    /// Per Nostracle of the quorum, its valid attestation.
    proofs: BTreeMap<String, SlotAttestationProof>,
}

/// The valid attestations for `slot` of `req`'s quorum in `view`, by author: the peer's own, and
/// those in the set it froze for this quorum. Each is signed by its author, so it does not matter
/// who shows it.
pub fn view_prices(
    req: &DisputeRequest,
    slot: u64,
    view: &SlotView,
) -> BTreeMap<String, SlotAttestationProof> {
    let own = match (&view.announcement, &view.attestation) {
        (Some(ann), Some(att)) => Some(SlotAttestationProof {
            announcement_event_json: ann.clone(),
            attestation_event_json: att.clone(),
        }),
        _ => None,
    };
    let quorum = &req.oracle_pubkeys_hex;
    let key = blind::frozen_slot_key(&req.currency, slot, quorum, req.oracle_quorum_threshold);
    let frozen = view.frozen.get(&key).into_iter().flatten();
    let mut out = BTreeMap::new();
    for p in own.iter().chain(frozen.take(quorum.len())) {
        if p.announcement_event_json.len() + p.attestation_event_json.len()
            > crate::round::MAX_PROOF_BYTES
        {
            continue;
        }
        match blind::slot_proof_price(&req.currency, slot, quorum, p) {
            Ok((author, _)) => {
                out.entry(author).or_insert_with(|| p.clone());
            }
            Err(e) => log::info!("a peer's price for slot {slot}: {e:#}"),
        }
    }
    out
}

fn intent_key(outpoint: &str, slot: u64, requester: &str) -> String {
    format!(
        "{}|{slot}|{}",
        outpoint.trim().to_lowercase(),
        requester.trim().to_lowercase()
    )
}

/// What the main loop needs to start a peer call in its own task.
#[derive(Clone)]
pub struct PeerCtx {
    pub http: reqwest::Client,
    pub nostr: Option<Client>,
    pub secret: SecretKey,
    pub own_hex: String,
    pub storage: FileStorage,
    /// `peer_api.peers`: addresses from the config, which win over the address events.
    pub overrides: HashMap<String, String>,
    pub rounds: Rounds,
    /// This Nostracle's own onion address, to see whether its peers can reach it.
    pub own_url: Option<String>,
    /// To check a coin that a peer's round names and this Nostracle does not know.
    pub chain: Arc<crate::chain::Chain>,
}

impl PeerCtx {
    pub fn me(&self) -> Me {
        Me {
            secret: self.secret,
            own_hex: self.own_hex.clone(),
            storage: self.storage.clone(),
        }
    }
}

impl PeerCalls {
    /// B1 for the main loop: `Some(outcome)` once the peers answered (or Δ passed); `None` while
    /// they are asked. The first call starts the task.
    pub fn intent_outcome(&self, ctx: &PeerCtx, intent: SignIntent, now: u64) -> Option<Outcome> {
        let key = intent_key(
            &intent.manifest.vtxo_outpoint,
            intent.slot,
            &intent.requester,
        );
        {
            let mut inner = self.inner.lock().unwrap();
            inner.intents.retain(|_, (at, o)| {
                let ttl = match o {
                    None | Some(Outcome::Sign) => OUTCOME_TTL_SECS,
                    Some(_) => REFUSAL_TTL_SECS,
                };
                now <= at.saturating_add(ttl)
            });
            if let Some((_, outcome)) = inner.intents.get(&key) {
                return outcome.clone();
            }
            inner.intents.insert(key.clone(), (now, None));
        }
        let calls = self.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let outcome = calls.run_intent(&ctx, &intent).await;
            log::info!("sign-intent {key}: {outcome:?}");
            // A round that started meanwhile counts on this Nostracle not having promised the
            // slot: no outcome, whatever the peers said. No `await` between here and the commit.
            let in_round = ctx
                .rounds
                .running(&intent.manifest.vtxo_outpoint, intent.slot)
                .is_some();
            let outcome = match outcome {
                Outcome::Wait => None,
                _ if in_round => None,
                _ if !ctx
                    .rounds
                    .is_current(&ctx.me(), &intent.manifest, crate::oracle::now()) =>
                {
                    None
                }
                o => settle_outcome(&ctx.storage, &intent, o),
            };
            let intents = &mut calls.inner.lock().unwrap().intents;
            match outcome {
                Some(o) => intents.insert(key, (crate::oracle::now(), Some(o))),
                // not committed, or in a round: a retry asks again
                None => intents.remove(&key),
            };
        });
        None
    }

    async fn run_intent(&self, ctx: &PeerCtx, intent: &SignIntent) -> Outcome {
        let peers = peers_of(&intent.manifest, &ctx.own_hex);
        let env = match Envelope::sign(
            &ctx.secret,
            "sign-intent",
            SIGN_INTENT_PATH,
            intent,
            intent.created_at,
        ) {
            Ok(e) => e,
            Err(e) => {
                log::warn!("sign-intent: {e:#}");
                return Outcome::Wait;
            }
        };
        let deadline = Duration::from_secs(peer_api::DELTA_SECS);
        let calls = peers.into_iter().map(|peer| {
            let env = env.clone();
            let calls = self.clone();
            let ctx = ctx.clone();
            async move {
                let answer = tokio::time::timeout(deadline, async {
                    loop {
                        if let Some(url) = calls.address_of(&ctx, &peer).await {
                            match post_intent(&ctx.http, &url, &env, &peer).await {
                                Ok(a) => return a,
                                Err(e) => log::info!("sign-intent to {peer}: {e:#}"),
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                })
                .await
                .ok();
                // A peer in a round shows its message, so this Nostracle joins too, without
                // waiting for the other peer. A round that it can no longer join is none an
                // honest Nostracle runs (`Round::join`), as long as this one was up when the round
                // started. After a restart that no longer holds: C3c (catching up).
                if let Some(env) = answer.as_ref().and_then(|a| a.round.as_ref()) {
                    match ctx.rounds.receive(&ctx.me(), env, crate::oracle::now()) {
                        Ok(out) => calls.send_rounds(&ctx, out),
                        Err(e) => log::info!("round of a sign-intent answer: {e:#}"),
                    }
                }
                (peer, answer)
            }
        });
        let answers: Vec<(String, IntentAnswer)> = join_spawned(calls)
            .await
            .into_iter()
            .filter_map(|(p, a)| a.filter(|a| a.answers(intent)).map(|a| (p, a)))
            .collect();
        if ctx
            .rounds
            .running(&intent.manifest.vtxo_outpoint, intent.slot)
            .is_some()
        {
            return Outcome::Wait;
        }
        let known: Vec<String> = self
            .cached_view_records(&intent.manifest, &ctx.own_hex, crate::oracle::now())
            .into_iter()
            .map(|(_, json)| json)
            .collect();
        let outcome = decide(intent, &answers, &known, &ctx.storage);
        if let Outcome::Fenced { round } = &outcome {
            if let Err(e) = rounds::adopt_fence(&ctx.me(), &intent.manifest, round) {
                log::warn!("take over the fence of slot {}: {e:#}", intent.slot);
            }
        }
        outcome
    }

    /// Send round messages to their peers, each in a task of its own, again until Δ passed.
    pub fn send_rounds(&self, ctx: &PeerCtx, out: Vec<Outgoing>) {
        for o in out {
            for peer in o.peers {
                let (calls, ctx, env) = (self.clone(), ctx.clone(), o.env.clone());
                tokio::spawn(async move {
                    let delta = Duration::from_secs(peer_api::DELTA_SECS);
                    let sent = tokio::time::timeout(delta, async {
                        loop {
                            if let Some(url) = calls.address_of(&ctx, &peer).await {
                                match post_round(&ctx.http, &url, &env).await {
                                    Ok(()) => return,
                                    Err(e) => log::info!("{} to {peer}: {e:#}", env.kind),
                                }
                            }
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    });
                    if sent.await.is_err() {
                        log::warn!("{} did not reach {peer} in time", env.kind);
                    }
                });
            }
        }
    }

    /// Move the rounds on, until the process ends.
    pub async fn run_rounds(&self, ctx: &PeerCtx) {
        let mut timer = tokio::time::interval(Duration::from_secs(crate::round::TICK_SECS / 2));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            let now = crate::oracle::now();
            let out = ctx.rounds.tick(&ctx.me(), now);
            self.send_rounds(ctx, out);
            for terms in self.next_to_catch_up(ctx, now) {
                self.catch_up(ctx, &terms, now);
            }
        }
    }

    /// Note every few seconds that this Nostracle is up and that its peers can reach it: it reads
    /// its own `/v1/info` through Tor. Until the process ends.
    pub async fn watch_reach(&self, ctx: &PeerCtx) {
        loop {
            let at = crate::oracle::now();
            let reached = match &ctx.own_url {
                None => Ok(()),
                Some(url) => {
                    let limit = Duration::from_secs(REACH_SECS);
                    tokio::time::timeout(limit, reach(&ctx.http, url, &ctx.own_hex))
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in {REACH_SECS} s")))
                }
            };
            let noted = reached.and_then(|()| {
                ctx.rounds.alive(&ctx.me(), at, crate::oracle::now())?;
                Ok(())
            });
            if let Err(e) = noted {
                log::warn!("peers may not reach this Nostracle: {e:#}");
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    /// The coins to catch up on now: those with a decided round that waits for it, then the ones
    /// tried longest ago, so coins whose peers are gone do not hold up the others.
    fn next_to_catch_up(&self, ctx: &PeerCtx, now: u64) -> Vec<DisputeRequest> {
        let mut coins = ctx.rounds.waiting(&ctx.me(), now);
        let behind = ctx.storage.coins_behind();
        if coins.is_empty() && behind.is_empty() {
            return coins;
        }
        let inner = self.inner.lock().unwrap();
        let tried = |m: &DisputeRequest| {
            let key = m.vtxo_outpoint.trim().to_lowercase();
            inner.tried.get(&key).copied().unwrap_or(0)
        };
        coins.extend(behind);
        coins.sort_by_key(tried);
        let busy = inner.catching_up.values().filter(|(_, known)| *known);
        coins.truncate(CATCH_UP_AT_ONCE.saturating_sub(busy.count()));
        coins
    }

    /// Read what the peers decided on a coin (`Rounds::catch_up`), in a task of its own. Not
    /// before the rounds that this Nostracle missed have ended. A coin it does not know is looked
    /// up first, and has its own limit: strangers can ask for made-up ones
    /// (Antigravity's review of PR 46).
    pub fn catch_up(&self, ctx: &PeerCtx, manifest: &DisputeRequest, now: u64) {
        let outpoint = manifest.vtxo_outpoint.trim().to_lowercase();
        let known = knows_contract(&ctx.storage, manifest);
        let (absence, back_at) = ctx.storage.last_absence();
        {
            let mut inner = self.inner.lock().unwrap();
            // twice Δ: also the pause after a try that no peer answered
            inner
                .catching_up
                .retain(|_, (at, _)| now <= at.saturating_add(2 * peer_api::DELTA_SECS));
            let busy = inner.catching_up.values().filter(|(_, k)| *k == known);
            let limit = if known { 4 } else { 1 } * CATCH_UP_AT_ONCE;
            if now <= back_at.saturating_add(rounds::SETTLE_SECS)
                || busy.count() >= limit
                || inner.catching_up.contains_key(&outpoint)
            {
                return;
            }
            inner.catching_up.insert(outpoint.clone(), (now, known));
            inner.tried.retain(|_, at| now <= at.saturating_add(86_400));
            inner.tried.insert(outpoint.clone(), now);
        }
        let (calls, ctx, manifest) = (self.clone(), ctx.clone(), manifest.clone());
        tokio::spawn(async move {
            let done = || calls.inner.lock().unwrap().catching_up.remove(&outpoint);
            if !known {
                if let Err(e) = ctx.chain.check_coin(&manifest).await {
                    log::info!("not catching up on {outpoint}: {e:#}");
                    done();
                    return;
                }
            }
            let reads = peers_of(&manifest, &ctx.own_hex).into_iter().map(|peer| {
                let (calls, ctx, outpoint) = (calls.clone(), ctx.clone(), outpoint.clone());
                async move {
                    let delta = Duration::from_secs(peer_api::DELTA_SECS);
                    tokio::time::timeout(delta, async {
                        loop {
                            if let Some(url) = calls.address_of(&ctx, &peer).await {
                                match get_coin(&ctx.http, &url, &peer, &outpoint).await {
                                    Ok(view) => return (peer, view),
                                    Err(e) => log::info!("coin view of {peer}: {e:#}"),
                                }
                            }
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    })
                    .await
                    .ok()
                }
            });
            let views: Vec<_> = join_spawned(reads).await.into_iter().flatten().collect();
            let now = crate::oracle::now();
            if ctx.storage.last_absence().0 != absence {
                // away again meanwhile: what it read may be too old
                done();
                return;
            }
            match ctx.rounds.catch_up(&ctx.me(), &manifest, &views, now) {
                Ok(out) => {
                    log::info!("caught up on {outpoint}");
                    calls.send_rounds(&ctx, out);
                    done();
                }
                Err(e) => log::warn!("catching up on {outpoint}: {e:#}"),
            }
        });
    }

    /// The lock records of the peers' fresh coin views for `req`'s coin (without fenced slots),
    /// and the peers that have no fresh view.
    fn view_records(
        &self,
        req: &DisputeRequest,
        own_hex: &str,
        now: u64,
    ) -> (Vec<(String, String)>, Vec<String>) {
        let outpoint = req.vtxo_outpoint.trim().to_lowercase();
        let mut out = vec![];
        let mut missing = vec![];
        let mut inner = self.inner.lock().unwrap();
        inner
            .views
            .retain(|_, (at, _)| now <= at.saturating_add(VIEW_TTL_SECS));
        for peer in peers_of(req, own_hex) {
            match inner.views.get(&(outpoint.clone(), peer.clone())) {
                Some((_, view)) => {
                    for (key, json) in &view.records {
                        let fenced = key
                            .split('|')
                            .nth(1)
                            .and_then(|s| s.parse::<u64>().ok())
                            .is_some_and(|s| view.fences.contains(&s));
                        if key.starts_with("8882|") && !fenced {
                            out.push((peer.clone(), json.clone()));
                        }
                    }
                    // a `Cert_2` it keeps may hold a record that its author shows nobody else
                    for (_, e) in view
                        .evidence
                        .iter()
                        .filter(|(s, _)| !view.fences.contains(s))
                    {
                        for json in &e.lock_records {
                            if let Ok(ev) = Event::from_json(json) {
                                out.push((ev.pubkey.to_hex(), json.clone()));
                            }
                        }
                    }
                }
                None => missing.push(peer),
            }
        }
        (out, missing)
    }

    fn cached_view_records(
        &self,
        req: &DisputeRequest,
        own_hex: &str,
        now: u64,
    ) -> Vec<(String, String)> {
        self.view_records(req, own_hex, now).0
    }

    /// B0 for the main loop: the lock records of the peers' fresh coin views for `outpoint`
    /// (without fenced slots). Starts a refresh in its own task when they are missing or old.
    pub fn peer_view_records(
        &self,
        ctx: &PeerCtx,
        req: &DisputeRequest,
        now: u64,
    ) -> Vec<(String, String)> {
        let outpoint = req.vtxo_outpoint.trim().to_lowercase();
        let (out, missing) = self.view_records(req, &ctx.own_hex, now);
        {
            let mut inner = self.inner.lock().unwrap();
            let running = inner
                .fetching
                .get(&outpoint)
                .is_some_and(|at| now <= at.saturating_add(peer_api::DELTA_SECS));
            if missing.is_empty() || running {
                return out;
            }
            inner.fetching.insert(outpoint.clone(), now);
        }
        let calls = self.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            // side by side: a dead peer does not hold up the other
            let fetches = missing.into_iter().map(|peer| {
                let calls = calls.clone();
                let ctx = ctx.clone();
                let outpoint = outpoint.clone();
                async move {
                    let Some(url) = calls.address_of(&ctx, &peer).await else {
                        return;
                    };
                    match get_coin(&ctx.http, &url, &peer, &outpoint).await {
                        Ok(view) => {
                            calls
                                .inner
                                .lock()
                                .unwrap()
                                .views
                                .insert((outpoint, peer), (crate::oracle::now(), view));
                        }
                        Err(e) => log::info!("coin view of {peer}: {e:#}"),
                    }
                }
            });
            join_spawned(fetches).await;
            calls.inner.lock().unwrap().fetching.remove(&outpoint);
        });
        out
    }

    /// P1: the peers' attestations for `slot`, read from them directly (`GET /v1/slots`) besides
    /// the relays, as far as they are here; and whether one is missing that the peers were not
    /// asked for since the grace ended. Until then a smaller set than all prices must not be used:
    /// it could leave out one that a peer has.
    ///
    /// Reads in a task of its own. Only for the slot that this Nostracle locked the coin for, so
    /// nobody makes it call made-up peers, or keeps it busy with many slots of one contract.
    pub fn peer_prices(
        &self,
        ctx: &PeerCtx,
        req: &DisputeRequest,
        slot: u64,
        now: u64,
    ) -> (Vec<(String, SlotAttestationProof)>, bool) {
        let locked = ctx.storage.get_exit_lock(&req.vtxo_outpoint);
        if !knows_contract(&ctx.storage, req)
            || locked.is_none_or(|l| l.target_slot_epoch != slot)
            || slot > now
        {
            return (vec![], false);
        }
        let quorum = &req.oracle_pubkeys_hex;
        let key = blind::frozen_slot_key(&req.currency, slot, quorum, req.oracle_quorum_threshold);
        let peers = peers_of(req, &ctx.own_hex);
        let after_grace = now >= slot.saturating_add(blind::SLOT_GRACE_SECS);
        let missing: Vec<String>;
        let answer;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.prices.retain(|_, p| {
                p.running
                    || p.asked_at
                        .is_some_and(|at| now <= at.saturating_add(PRICE_KEEP_SECS))
            });
            let reads = inner.prices.values().filter(|p| p.running).count();
            let none = SlotPrices::default();
            let known = inner.prices.get(&key).unwrap_or(&none);
            missing = peers
                .into_iter()
                .filter(|p| !known.proofs.contains_key(p))
                .collect();
            let first = known.asked_at.is_none() || after_grace && !known.asked_after_grace;
            let retry = known
                .asked_at
                .is_some_and(|at| now > at.saturating_add(PRICE_RETRY_SECS));
            let start = !missing.is_empty()
                && !known.running
                && (first && reads < PRICE_READS || retry && reads < PRICE_READS / 2);
            let proofs = known.proofs.iter();
            answer = (
                proofs.map(|(k, p)| (k.clone(), p.clone())).collect(),
                !known.asked_after_grace && !missing.is_empty(),
            );
            if !start {
                return answer;
            }
            if !inner.prices.contains_key(&key) && inner.prices.len() >= PRICE_SLOTS {
                let idle = inner.prices.iter().filter(|(_, p)| !p.running);
                let oldest = idle.min_by_key(|(_, p)| p.asked_at).map(|(k, _)| k.clone());
                oldest.map(|k| inner.prices.remove(&k));
            }
            inner.prices.entry(key.clone()).or_default().running = true;
        }
        let began = tokio::time::Instant::now();
        let (calls, ctx, req) = (self.clone(), ctx.clone(), req.clone());
        tokio::spawn(async move {
            let reads = missing.into_iter().map(|peer| {
                let (calls, ctx, req, key) = (calls.clone(), ctx.clone(), req.clone(), key.clone());
                async move {
                    let delta = Duration::from_secs(peer_api::DELTA_SECS);
                    let view = tokio::time::timeout(delta, async {
                        loop {
                            if let Some(url) = calls.address_of(&ctx, &peer).await {
                                match get_slot(&ctx.http, &url, &peer, &req.currency, slot).await {
                                    Ok(view) => return view,
                                    Err(e) => log::info!("slot view of {peer}: {e:#}"),
                                }
                            }
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    })
                    .await;
                    let Ok(view) = view else { return };
                    let found = view_prices(&req, slot, &view);
                    if let Some(known) = calls.inner.lock().unwrap().prices.get_mut(&key) {
                        for (author, proof) in found {
                            known.proofs.entry(author).or_insert(proof);
                        }
                    }
                }
            });
            join_spawned(reads).await;
            if let Some(known) = calls.inner.lock().unwrap().prices.get_mut(&key) {
                known.running = false;
                known.asked_at = Some(now.saturating_add(began.elapsed().as_secs()));
                known.asked_after_grace |= after_grace;
            }
        });
        answer
    }

    /// How many slots the peers were, or are being, asked for.
    #[cfg(test)]
    pub(crate) fn slots_asked(&self) -> usize {
        self.inner.lock().unwrap().prices.len()
    }

    /// A peer's address: the config first, then its latest `kind: 30078` event.
    async fn address_of(&self, ctx: &PeerCtx, peer: &str) -> Option<String> {
        if let Some(url) = ctx.overrides.get(peer) {
            return Some(url.clone());
        }
        let now = crate::oracle::now();
        if let Some((at, url)) = self.inner.lock().unwrap().addresses.get(peer) {
            if now <= at.saturating_add(ADDRESS_TTL_SECS) {
                return Some(url.clone());
            }
        }
        let client = ctx.nostr.as_ref()?;
        let author = PublicKey::from_hex(peer).ok()?;
        let filter = Filter::new()
            .kind(Kind::Custom(peer_api::KIND_PEER_ADDRESS))
            .author(author)
            .custom_tag(
                SingleLetterTag::lowercase(Alphabet::D),
                peer_api::PEER_ADDRESS_D,
            )
            .limit(10);
        let events: Vec<Event> = client
            .fetch_events(filter, Duration::from_secs(10))
            .await
            .ok()?
            .into_iter()
            .collect();
        let url = peer_api::peer_address(&events, peer)?;
        self.inner
            .lock()
            .unwrap()
            .addresses
            .insert(peer.to_string(), (now, url.clone()));
        Some(url)
    }
}

/// The quorum Nostracles of `req` other than `own_hex`.
pub fn peers_of(req: &DisputeRequest, own_hex: &str) -> Vec<String> {
    let own = own_hex.trim().to_lowercase();
    let mut peers: Vec<String> = req
        .oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .filter(|p| *p != own)
        .collect();
    peers.sort();
    peers.dedup();
    peers
}

/// Run `futs` side by side, each in its own task, and collect what they return.
async fn join_spawned<F>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut out = vec![];
    for h in futs.into_iter().map(tokio::spawn).collect::<Vec<_>>() {
        if let Ok(v) = h.await {
            out.push(v);
        }
    }
    out
}

/// The most a peer's answer may hold: a malicious peer must not fill this Nostracle's memory.
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// `res`'s body as an envelope, read up to `MAX_RESPONSE_BYTES` only.
async fn read_envelope(res: reqwest::Response) -> Result<Envelope> {
    let mut res = res.error_for_status()?;
    ensure!(
        res.content_length().unwrap_or(0) <= MAX_RESPONSE_BYTES as u64,
        "the answer is too large"
    );
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= MAX_RESPONSE_BYTES,
            "the answer is too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

/// `POST /v1/sign-intent` to `peer` at `url`; its answer, opened and signed by `peer`.
pub async fn post_intent(
    http: &reqwest::Client,
    url: &str,
    env: &Envelope,
    peer: &str,
) -> Result<IntentAnswer> {
    let res = read_envelope(
        http.post(format!("{}{SIGN_INTENT_PATH}", url.trim_end_matches('/')))
            .json(env)
            .send()
            .await?,
    )
    .await?;
    let v = peer_api::open(
        &res,
        "sign-intent-answer",
        SIGN_INTENT_PATH,
        Some(peer),
        crate::oracle::now(),
    )?;
    Ok(serde_json::from_value(v)?)
}

/// Whether `url` answers as `own_hex`.
async fn reach(http: &reqwest::Client, url: &str, own_hex: &str) -> Result<()> {
    let path = "/v1/info";
    let url = format!("{}{path}", url.trim_end_matches('/'));
    let env = read_envelope(http.get(url).send().await?).await?;
    peer_api::open(&env, "info", path, Some(own_hex), crate::oracle::now())?;
    Ok(())
}

/// `POST /v1/round` to the peer at `url`. `Ok` once it has the message, also when it has no use
/// for it: sending it again would not change that.
pub async fn post_round(http: &reqwest::Client, url: &str, env: &Envelope) -> Result<()> {
    let path = crate::round::ROUND_PATH;
    let res = http
        .post(format!("{}{path}", url.trim_end_matches('/')))
        .json(env)
        .send()
        .await?;
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        log::info!("{}: refused", env.kind);
        return Ok(());
    }
    res.error_for_status()?;
    Ok(())
}

/// `GET /v1/slots/{currency}/{slot}` from `peer` at `url`, opened and signed by `peer`.
pub async fn get_slot(
    http: &reqwest::Client,
    url: &str,
    peer: &str,
    currency: &str,
    slot: u64,
) -> Result<SlotView> {
    let path = peer_api::slot_path(currency, slot);
    let url = format!("{}{path}", url.trim_end_matches('/'));
    let res = read_envelope(http.get(url).send().await?).await?;
    let v = peer_api::open(&res, "slot", &path, Some(peer), crate::oracle::now())?;
    Ok(serde_json::from_value(v)?)
}

/// `GET /v1/coins/{outpoint}` from `peer` at `url`, opened and signed by `peer`.
pub async fn get_coin(
    http: &reqwest::Client,
    url: &str,
    peer: &str,
    outpoint: &str,
) -> Result<CoinView> {
    let path = peer_api::coin_path(outpoint);
    let res = read_envelope(
        http.get(format!("{}{path}", url.trim_end_matches('/')))
            .send()
            .await?,
    )
    .await?;
    let v = peer_api::open(&res, "coin", &path, Some(peer), crate::oracle::now())?;
    Ok(serde_json::from_value(v)?)
}
