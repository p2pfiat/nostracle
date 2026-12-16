//! Build step 3, part C3b (`drafts/part-c-design.md`, 3.4): runs the rounds of [`crate::round`].
//! It keeps the running ones, builds this Nostracle's statement, stores what they decide and
//! collects the proof. Everything takes the time as a parameter and returns the messages to
//! send; `intent::PeerCalls` sends them.

use crate::blind;
use crate::dispute::{self, DisputeRequest};
use crate::intent::peers_of;
use crate::peer_api::Envelope;
use crate::price::Fiat;
use crate::round::{
    self, earliest_start, Action, OutcomeMsg, Reason, Round, RoundKey, RoundOutcome, Statement,
    KIND_FORWARD, KIND_OUTCOME, KIND_STATE, ROUND_PATH,
};
use crate::storage::{FileStorage, SlotEvidence, StoredRound};
use anyhow::{anyhow, ensure, Context, Result};
use kormir::bitcoin::secp256k1::SecretKey;
use nostr_sdk::JsonUtil;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Rounds of one coin that one Nostracle may have running here, as long as it alone shows them.
pub const MAX_STARTED_PER_COIN: usize = 4;

/// A message for these peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub peers: Vec<String>,
    pub env: Envelope,
}

struct Running {
    round: Round,
    /// Decided, but not stored yet: tried again at every tick. Until then nothing is signed.
    decided: Option<RoundOutcome>,
    /// Storing it failed, and the log says so.
    stuck: bool,
    /// Peers' words on the outcome that came before this Nostracle decided.
    words: Vec<Envelope>,
}

/// The running rounds. Cheap to clone: clones share them.
#[derive(Clone, Default)]
pub struct Rounds {
    running: Arc<Mutex<BTreeMap<RoundKey, Running>>>,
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
        let rec = storage.nostr_record(&format!("{}-{slot}", fiat.pair()));
        if let (Some(ann), Some(att)) = (rec.announcement, rec.attestation) {
            known.add(&SlotEvidence {
                lock_records: vec![],
                slot_attestations: vec![blind::SlotAttestationProof {
                    announcement_event_json: ann.as_json(),
                    attestation_event_json: att.as_json(),
                }],
            });
        }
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
        Ok(enter(&mut running, me, round, actions))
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
            let actions = r.round.receive(&me.secret, &me.own_hex, env, now)?;
            return Ok(outgoing(me, &r.round, actions));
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
        Ok(enter(&mut running, me, round, actions))
    }

    /// Move every round on. Call it at least every `round::TICK_SECS`.
    pub fn tick(&self, me: &Me, now: u64) -> Vec<Outgoing> {
        let mut out = vec![];
        let mut running = self.running.lock().unwrap();
        let mut over = vec![];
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
                        out.extend(outgoing(me, &r.round, actions));
                    }
                    Err(e) => log::error!("round on {}: {e:#}", key.outpoint),
                }
            }
            let Some(outcome) = &r.decided else { continue };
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
        out
    }
}

fn enter(
    running: &mut BTreeMap<RoundKey, Running>,
    me: &Me,
    round: Round,
    actions: Vec<Action>,
) -> Vec<Outgoing> {
    let out = outgoing(me, &round, actions);
    running.insert(
        round.key().clone(),
        Running {
            round,
            decided: None,
            stuck: false,
            words: vec![],
        },
    );
    out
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
        // the last word of each peer
        r.words.retain(|w| !w.signer.eq_ignore_ascii_case(&signer));
        r.words.push(word.clone());
        return Ok(());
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
        .apply_round(&r.key, &r.outcome, &SlotEvidence::default())?;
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
}
