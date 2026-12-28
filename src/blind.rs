//! Blind Oracles (Contract Manifest v6): post-request slot pricing & side-based exit authorization.
//!
//! Eliminates band-edge gaming (E1), stale-price arbitrage (E2), and holding signed exits in a
//! drawer (E3) while preserving the USD/EUR spending-wallet model:
//! - **Short side** (`user` when `side == "short"`, `lp` when `side == "long"`) may initiate a
//!   forced exit **at any time**, keeping pro-rata USD/EUR APR yield accrued up to `min(slot, ends_at)`.
//! - **Long side** may initiate a forced exit only from `ends_at` onwards (`now >= ends_at`), or
//!   earlier when Arkade coin expiry is `< 24 hours` away (`expires_at - now < 86_400`).
//!
//! Flow:
//! 1. **Phase 1 (`request_exit` -> `ExitRequestLock` + `kind: 8882`):** Requester sends a signed
//!    exit request naming a future slot `target_slot_epoch` (`slot_interval_secs`-aligned, >= `now + 30`).
//!    Each oracle locks `vtxo_outpoint -> target_slot_epoch` atomically and publishes `kind: 8882`.
//! 2. **Phase 2 (`sign_dispute` at `now >= target_slot_epoch`):** Either party may finish the exit
//!    through its own Tapscript leaf using the deterministic quorum price `P_slot` computed from
//!    verified `kind: 88` + `kind: 89` slot attestations (zero ±1% drift band; ±1 sat rounding).

use crate::dispute::{
    compute_manifest_hash_v6_fields, oracle_xonly, verify_v6_manifest_fields,
    verify_v7_manifest_fields, DisputeRequest, OraclePayoutScript, DEFAULT_WIPEOUT_THRESHOLD_BPS,
};
use crate::nip88;
use crate::price::Fiat;
use crate::social::decode_attested_price;
use crate::storage::FileStorage;
use anyhow::{ensure, Context, Result};
use kormir::bitcoin::hashes::{sha256, Hash};
use kormir::bitcoin::secp256k1::schnorr::Signature as SchnorrSig;
use kormir::bitcoin::secp256k1::{Message, Secp256k1, SecretKey, XOnlyPublicKey};
use nostr_sdk::prelude::{Event, JsonUtil, Kind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Nostr event kind for publicly recorded v6 exit requests (`#x: outpoint`).
pub const KIND_EXIT_REQUEST: u16 = 8882;
/// Tagged hash domain for Phase-1 exit request signatures.
pub const EXIT_REQUEST_TAG_V6: &[u8] = b"p2pfiat/exit-request/v6";
/// `target_slot_epoch` must be strictly in the future by at least this many seconds.
pub const MIN_SLOT_LEAD_SECS: u64 = 30;
/// Draft 5, P2: Nostracle clocks differ a little, so the slot after the next one is also accepted
/// in the last few seconds before the next slot closes (a window of 35 s before it).
pub const SLOT_CLOCK_TOLERANCE_SECS: u64 = 5;
/// Draft 5, P1: during this long after `slot_epoch` a slot is priced only with all `n`
/// attestations, so honest Nostracles cannot price it from different subsets. It matches the
/// default `max_attest_delay_secs` (1 h): an honest Nostracle has attested by then. After it, a
/// `k`-of-`n` subset is enough, for a quorum with a Nostracle that is down.
pub const SLOT_GRACE_SECS: u64 = 3_600;
/// When only 2 oracle attestations are available at a slot, they must agree within 1%.
pub const TWO_ORACLE_MAX_SPREAD: f64 = 0.01;
/// Draft 5, P5: the counterparty may replace a slot that nobody settled once this long has
/// passed after the end of the slot (`target_slot_epoch + slot_interval_secs`).
pub const SLOT_FENCE_SECS: u64 = 60;
/// Draft 5, P5: the requester may replace its own slot only when it can never be priced, and only
/// this long after the slot, so it cannot take a second look at the price (gap C). Two hours, so
/// it is well past `max_attest_delay_secs` (default 1 h): a slow honest peer has attested by then.
pub const REQUESTER_REPLACE_AFTER_SECS: u64 = 7_200;
/// Long side may force an early exit if Arkade batch expiry is within 24 hours.
pub const ARK_EXPIRY_GRACE_SECS: u64 = 86_400;

/// Pair of raw Nostr JSON events (`kind: 88` announcement + `kind: 89` attestation) for one
/// oracle at a given slot epoch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotAttestationProof {
    pub announcement_event_json: String,
    pub attestation_event_json: String,
}

/// Phase-1 NIP-17 RPC payload (`method: "request_exit"`) for a v6 Blind Oracle contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitRequest {
    pub contract_id: String,
    pub vtxo_outpoint: String,
    pub currency: String,
    #[serde(default = "default_side")]
    pub side: String,
    pub total_collateral_sats: u64,
    pub notional_fiat: f64,
    pub opened_at: u64,
    pub funding_rate_bps_per_day: f64,
    pub user_pubkey_hex: String,
    pub lp_pubkey_hex: String,
    pub user_manifest_sig_hex: String,
    pub lp_manifest_sig_hex: String,
    pub vtxo_pk_script_hex: String,
    #[serde(default)]
    pub dispute_script_hex: String,
    pub user_payout_script_hex: String,
    pub lp_payout_script_hex: String,
    pub manifest_version: u8,
    #[serde(default)]
    pub dispute_leaf_hashes_hex: Vec<String>,
    pub ends_at: u64,
    #[serde(default)]
    pub user_ark_script_hex: String,
    #[serde(default)]
    pub lp_ark_script_hex: String,
    #[serde(default)]
    pub ark_server_pubkey_hex: String,
    pub slot_interval_secs: u64,
    pub oracle_quorum_threshold: u8,
    pub oracle_pubkeys_hex: Vec<String>,
    pub requester_pubkey_hex: String,
    pub target_slot_epoch: u64,
    pub exit_request_sig_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dispute_mode: String,
    #[serde(default)]
    pub early_exit_fee_bps: u16,
    #[serde(default)]
    pub opening_fee_bps: u16,
    #[serde(default = "default_fee_payer_role")]
    pub fee_payer_role: String,
    #[serde(default)]
    pub exit_reserve_sats: u64,
    #[serde(default)]
    pub oracle_fee_sats: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oracle_payout_scripts: Vec<OraclePayoutScript>,
    #[serde(default = "default_wipeout_threshold_bps")]
    pub wipeout_threshold_bps: u16,
    #[serde(default)]
    pub watchtower_bounty_sats: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub watchtower_bounty_script_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub watchtower_fee_script_hex: String,
    #[serde(default)]
    pub watchtower_start_at: u64,
    #[serde(default)]
    pub long_exit_delay_secs: u64,
    /// Draft 5, P3: raw `kind: 8882` lock records of peer Nostracles for `target_slot_epoch`, as
    /// Nostr event JSON. A `Cert_2` lets this Nostracle join a slot outside the window of P2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock_records: Vec<String>,
}

fn default_side() -> String {
    "short".to_string()
}

fn default_fee_payer_role() -> String {
    "user".to_string()
}

fn default_wipeout_threshold_bps() -> u16 {
    DEFAULT_WIPEOUT_THRESHOLD_BPS
}

/// Persistent single-slot lock per `vtxo_outpoint` recorded during Phase 1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitRequestLock {
    pub contract_id: String,
    pub vtxo_outpoint: String,
    pub manifest_hash_hex: String,
    pub oracle_pubkey_hex: String,
    pub requester_pubkey_hex: String,
    pub target_slot_epoch: u64,
    pub exit_request_sig_hex: String,
    pub locked_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dispute_mode: String,
    #[serde(default)]
    pub near_ark_expiry: bool,
    /// Taken with a `Cert_2` (draft 5, P3). On its slot, such a lock moves to another requester
    /// only for a lower pubkey, so a malicious Nostracle that locked the slot for both parties
    /// cannot make honest ones flip between them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub certified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitRequestRpcRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(rename = "reqId")]
    pub req_id: String,
    pub method: String,
    pub params: ExitRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitRequestRpcResponse {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(rename = "reqId")]
    pub req_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ExitRequestLock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse an incoming NIP-17 rumor JSON as a `request_exit` RPC call.
pub fn parse_exit_request_rpc(content: &str) -> Option<ExitRequestRpcRequest> {
    let v: serde_json::Value = serde_json::from_str(content).ok()?;
    if v.get("type")?.as_str()? != "p2pfiat-rpc-req" {
        return None;
    }
    if v.get("method")?.as_str()? != "request_exit" {
        return None;
    }
    serde_json::from_value(v).ok()
}

/// Return `(short_pubkey_hex, long_pubkey_hex)` (lowercase) from `side`, `user_pubkey_hex`, `lp_pubkey_hex`.
pub fn short_and_long_pubkeys(side: &str, user_pk: &str, lp_pk: &str) -> (String, String) {
    let u = user_pk.trim().to_lowercase();
    let l = lp_pk.trim().to_lowercase();
    if side.trim().eq_ignore_ascii_case("long") {
        // User is 2x Long, LP is Short
        (l, u)
    } else {
        // User is Short (USD/EUR), LP is 2x Long
        (u, l)
    }
}

/// Deterministic BIP-340 tagged hash signed by the Phase-1 exit requester.
pub fn compute_exit_request_hash(
    manifest_hash: &[u8; 32],
    requester_pubkey_hex: &str,
    target_slot_epoch: u64,
) -> [u8; 32] {
    let msg = format!(
        "{}|{}|{}",
        hex::encode(manifest_hash),
        requester_pubkey_hex.trim().to_lowercase(),
        target_slot_epoch
    );
    let tag_hash = sha256::Hash::hash(EXIT_REQUEST_TAG_V6);
    let mut preimage = Vec::with_capacity(64 + msg.len());
    preimage.extend_from_slice(tag_hash.as_byte_array());
    preimage.extend_from_slice(tag_hash.as_byte_array());
    preimage.extend_from_slice(msg.as_bytes());
    sha256::Hash::hash(&preimage).to_byte_array()
}

/// Convert `ExitRequest` to a dummy `DisputeRequest` view for shared manifest hashing & signature checks.
pub(crate) fn manifest_view(req: &ExitRequest) -> DisputeRequest {
    DisputeRequest {
        contract_id: req.contract_id.clone(),
        vtxo_outpoint: req.vtxo_outpoint.clone(),
        currency: req.currency.clone(),
        side: req.side.clone(),
        total_collateral_sats: req.total_collateral_sats,
        notional_fiat: req.notional_fiat,
        opened_at: req.opened_at,
        dispute_timestamp: req.opened_at,
        funding_rate_bps_per_day: req.funding_rate_bps_per_day,
        bounty_sats: 0,
        miner_fee_sats: 0,
        fee_paid_sats: 0,
        user_pubkey_hex: req.user_pubkey_hex.clone(),
        lp_pubkey_hex: req.lp_pubkey_hex.clone(),
        user_manifest_sig_hex: req.user_manifest_sig_hex.clone(),
        lp_manifest_sig_hex: req.lp_manifest_sig_hex.clone(),
        raw_tx_hex: String::new(),
        vtxo_pk_script_hex: req.vtxo_pk_script_hex.clone(),
        dispute_script_hex: req.dispute_script_hex.clone(),
        user_payout_script_hex: req.user_payout_script_hex.clone(),
        lp_payout_script_hex: req.lp_payout_script_hex.clone(),
        sighash_hex: None,
        manifest_version: req.manifest_version,
        dispute_leaf_hashes_hex: req.dispute_leaf_hashes_hex.clone(),
        ends_at: req.ends_at,
        user_exit_sig_hex: None,
        party_sig_hex: None,
        user_ark_script_hex: req.user_ark_script_hex.clone(),
        lp_ark_script_hex: req.lp_ark_script_hex.clone(),
        ark_server_pubkey_hex: req.ark_server_pubkey_hex.clone(),
        dispute_mode: req.dispute_mode.clone(),
        raw_ck_tx_hex: String::new(),
        checkpoint_tapscript_hex: String::new(),
        party_ark_sig_hex: None,
        party_ck_sig_hex: None,
        ark_sighash_hex: None,
        ck_sighash_hex: None,
        ark_stage: String::new(),
        final_ark_tx_b64: String::new(),
        slot_interval_secs: req.slot_interval_secs,
        oracle_quorum_threshold: req.oracle_quorum_threshold,
        oracle_pubkeys_hex: req.oracle_pubkeys_hex.clone(),
        target_slot_epoch: 0,
        slot_attestations: Vec::new(),
        early_exit_fee_bps: req.early_exit_fee_bps,
        opening_fee_bps: req.opening_fee_bps,
        fee_payer_role: req.fee_payer_role.clone(),
        exit_reserve_sats: req.exit_reserve_sats,
        oracle_fee_sats: req.oracle_fee_sats,
        oracle_payout_scripts: req.oracle_payout_scripts.clone(),
        wipeout_threshold_bps: req.wipeout_threshold_bps,
        watchtower_bounty_sats: req.watchtower_bounty_sats,
        watchtower_bounty_script_hex: req.watchtower_bounty_script_hex.clone(),
        watchtower_fee_script_hex: req.watchtower_fee_script_hex.clone(),
        watchtower_start_at: req.watchtower_start_at,
        long_exit_delay_secs: req.long_exit_delay_secs,
        near_ark_expiry: false,
        lock_records: req.lock_records.clone(),
    }
}

/// Validate Phase-1 exit authorization, slot timing, manifest & requester signatures, and record
/// an atomic single-slot `ExitRequestLock` per `vtxo_outpoint`.
pub fn evaluate_and_lock_exit_request(
    oracle_sk: &SecretKey,
    req: &ExitRequest,
    now: u64,
    ark_expires_at: Option<u64>,
    storage: &FileStorage,
) -> Result<ExitRequestLock> {
    evaluate_and_lock_exit_request_with_peer_state(
        oracle_sk,
        req,
        now,
        ark_expires_at,
        storage,
        SlotState::default(),
        &[],
    )
}

/// What this Nostracle knows about the slot a coin is locked to, for `may_replace_exit_lock`.
/// `None`: unknown, for example when too few relays answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotState {
    /// Quorum attestations of the slot, counted once no Nostracle may still attest it.
    pub prices: Option<usize>,
    /// Quorum Nostracles that locked the coin to the slot (this one included), from their
    /// `kind: 8882` records, counted once the slot and its fence are over.
    pub locks: Option<usize>,
    /// A peer showed a signature for the slot backed by a `Cert_2` (`peer_signed_slot`): the
    /// slot is finished at its price and never gives way (draft 5, P5).
    pub signed: bool,
    /// The slot is committed (part C: a peer's `sign-intent`, or a round that decided to keep
    /// it): it never gives way either.
    pub committed: bool,
    /// Part C: the slot gives way only through a round; whether one fenced it. `None`: part C is
    /// off, and this Nostracle judges `prices` and `locks` itself.
    pub by_round: Option<bool>,
}

impl SlotState {
    pub fn prices(prices: Option<usize>) -> Self {
        Self {
            prices,
            ..Self::default()
        }
    }
}

/// Whether a lock on `existing` may give way to a new slot (draft 5, P5). Never once this
/// Nostracle signed a payout for the coin. A slot that a quorum locked and priced is finished by
/// either party at its price (P4); moving it would hand someone a second price.
/// - The counterparty: once the slot, its interval and `SLOT_FENCE_SECS` are over, when the slot
///   can never be priced (fewer prices than the threshold), or when fewer than the threshold
///   locked it, so no quorum can ever sign it.
/// - The requester itself: only `REQUESTER_REPLACE_AFTER_SECS` after the slot, and only when the
///   slot can never be priced, or when fewer than the threshold locked it. The last case frees an
///   honest requester whose request reached one Nostracle just before the slot closed and the
///   others just after; the 2 hours keep a second look at the price late. A sub-quorum slot then
///   still holds a price option for a requester with one malicious Nostracle, until the fence of
///   draft 5 P5 (build step 3) stops a Nostracle from signing a slot that was moved.
pub fn may_replace_exit_lock(
    existing: &ExitRequestLock,
    requester: &str,
    slot_interval_secs: u64,
    threshold: u8,
    slot_state: SlotState,
    signed: bool,
    now: u64,
) -> bool {
    may_move_slot(
        existing.target_slot_epoch,
        &existing.requester_pubkey_hex,
        requester,
        slot_interval_secs,
        threshold,
        slot_state,
        signed,
        now,
    )
}

/// `may_replace_exit_lock` for a lock on `slot` taken by `holder`: its own or a peer's.
#[allow(clippy::too_many_arguments)]
pub fn may_move_slot(
    slot: u64,
    holder: &str,
    requester: &str,
    slot_interval_secs: u64,
    threshold: u8,
    slot_state: SlotState,
    signed: bool,
    now: u64,
) -> bool {
    if let Some(fenced) = slot_state.by_round {
        // the Nostracles decided it together; a single peer's later word changes nothing
        let same = requester.trim().eq_ignore_ascii_case(holder.trim());
        return fenced
            && !signed
            && (!same || now >= slot.saturating_add(REQUESTER_REPLACE_AFTER_SECS));
    }
    if signed || slot_state.signed || slot_state.committed || slot_interval_secs == 0 {
        return false;
    }
    let k = usize::from(threshold);
    let unpriceable = slot_state.prices.is_some_and(|n| n < k);
    let sub_quorum = slot_state.locks.is_some_and(|n| n < k);
    if !requester.trim().eq_ignore_ascii_case(holder.trim()) {
        return (unpriceable || sub_quorum)
            && now
                >= slot
                    .saturating_add(slot_interval_secs)
                    .saturating_add(SLOT_FENCE_SECS);
    }
    (unpriceable || sub_quorum) && now >= slot.saturating_add(REQUESTER_REPLACE_AFTER_SECS)
}

/// The next slot: the first aligned slot at least `MIN_SLOT_LEAD_SECS` ahead.
pub fn next_slot(now: u64, slot_interval_secs: u64) -> u64 {
    let step = slot_interval_secs.max(1);
    now.saturating_add(MIN_SLOT_LEAD_SECS).div_ceil(step) * step
}

/// A peer's lock of this coin on a slot, as its `kind: 8882` record says, with what this
/// Nostracle knows about that slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSlot {
    pub slot: u64,
    /// The party whose request the peer locked.
    pub requester: String,
    pub state: SlotState,
}

/// Draft 5, P2 (gap A): a Nostracle locks only the next slot, so a requester cannot hold two
/// slots at once and pick the better price.
/// - In the last `SLOT_CLOCK_TOLERANCE_SECS` before the next slot closes (35 s to 30 s before
///   it), the slot after it is accepted too, for a requester whose clock runs ahead.
/// - The earliest slot wins: a peer's lock on an earlier slot counts as this Nostracle's own, so
///   a later slot is possible only where that lock may give way (P5, `may_move_slot`).
pub fn check_next_slot(
    target: u64,
    slot_interval_secs: u64,
    now: u64,
    requester: &str,
    threshold: u8,
    peer_slots: &[PeerSlot],
) -> Result<()> {
    let next = next_slot(now, slot_interval_secs);
    let closing = now
        .saturating_add(MIN_SLOT_LEAD_SECS)
        .saturating_add(SLOT_CLOCK_TOLERANCE_SECS)
        >= next;
    ensure!(
        target == next || (target == next.saturating_add(slot_interval_secs) && closing),
        "target_slot_epoch {target} is not the next slot {next} (oracle time {now})"
    );
    check_earliest_slot(
        target,
        slot_interval_secs,
        now,
        requester,
        threshold,
        peer_slots,
    )
}

/// The earliest slot wins (draft 5, P2): a peer's lock on a slot before `target` counts as this
/// Nostracle's own, so `target` is possible only where that lock may give way (`may_move_slot`).
pub fn check_earliest_slot(
    target: u64,
    slot_interval_secs: u64,
    now: u64,
    requester: &str,
    threshold: u8,
    peer_slots: &[PeerSlot],
) -> Result<()> {
    for peer in peer_slots.iter().filter(|p| p.slot < target) {
        ensure!(
            may_move_slot(
                peer.slot,
                &peer.requester,
                requester,
                slot_interval_secs,
                threshold,
                peer.state,
                false,
                now,
            ),
            "a peer holds this coin on the earlier slot {}; the earliest slot wins",
            peer.slot
        );
    }
    Ok(())
}

/// Same as `evaluate_and_lock_exit_request`, but a lock on another slot may give way to this one
/// under the rules of `may_replace_exit_lock`, with `existing_slot` what this Nostracle knows
/// about the locked slot. `peer_slots`: the slots that quorum peers locked this coin to, as their
/// `kind: 8882` records say.
pub fn evaluate_and_lock_exit_request_with_peer_state(
    oracle_sk: &SecretKey,
    req: &ExitRequest,
    now: u64,
    ark_expires_at: Option<u64>,
    storage: &FileStorage,
    existing_slot: SlotState,
    peer_slots: &[PeerSlot],
) -> Result<ExitRequestLock> {
    ensure!(
        matches!(req.manifest_version, 6..=9),
        "request_exit requires manifest_version 6 to 9 (got {})",
        req.manifest_version
    );
    let view = manifest_view(req);
    let own_xonly = oracle_xonly(oracle_sk);
    let own_hex = hex::encode(own_xonly.serialize());
    if req.manifest_version >= 7 {
        verify_v7_manifest_fields(&view, Some(&own_xonly))?;
    } else {
        verify_v6_manifest_fields(&view, Some(&own_xonly))?;
    }
    crate::dispute::verify_manifest_signatures(&view)?;
    ensure!(
        req.ends_at >= req.opened_at,
        "ends_at {} precedes opened_at {}",
        req.ends_at,
        req.opened_at
    );

    let manifest_hash = compute_manifest_hash_v6_fields(&view);
    let requester = req.requester_pubkey_hex.trim().to_lowercase();
    let (short_pk, long_pk) =
        short_and_long_pubkeys(&req.side, &req.user_pubkey_hex, &req.lp_pubkey_hex);
    ensure!(
        requester == short_pk || requester == long_pk,
        "requester_pubkey_hex is neither the short nor the long party"
    );

    // Side-based authorization:
    // - v6: Short side may exit at any time; Long side only >= ends_at or <24h before Ark expiry.
    // - v7 (Measure #3): Symmetrical early exit — both short and long (user and LP) may exit any time.
    // - v9: the long side is locked for the term and settles at a price of after it. No exception: a
    //   coin near its expiry is kept by putting it onchain, which needs no Nostracle, and every
    //   honest Nostracle refuses alike, so a `Cert_2` for such a slot proves nothing.
    let near_ark_expiry =
        ark_expires_at.is_some_and(|exp| exp <= now.saturating_add(ARK_EXPIRY_GRACE_SECS));
    // Draft 5, P3: with a `Cert_2` (the locks of enough peers on this slot for this requester),
    // this Nostracle joins the slot late, so honest Nostracles always end up on one slot. Of the
    // peers in a `Cert_2`, at most one is malicious, so an honest one accepted the request.
    let joining = cert_peers(
        &view,
        req.target_slot_epoch,
        &requester,
        &own_hex,
        &req.lock_records,
    )
    .len()
        >= cert_size(req.oracle_quorum_threshold);
    if req.manifest_version == 6 && requester == long_pk && now < req.ends_at && !joining {
        ensure!(
            near_ark_expiry,
            "the term ends at {} (oracle time {now}); before that only the short side may request an exit",
            req.ends_at
        );
    }

    ensure!(
        req.manifest_version < 9 || requester != long_pk || req.target_slot_epoch >= req.ends_at,
        "the long side is locked until {}; slot {} is before that",
        req.ends_at,
        req.target_slot_epoch
    );

    // Verify requester's BIP-340 signature over the exit request hash.
    let req_pk_bytes = hex::decode(&requester).context("invalid requester_pubkey_hex")?;
    let req_pk =
        XOnlyPublicKey::from_slice(&req_pk_bytes).context("invalid requester x-only pubkey")?;
    let req_sig_bytes =
        hex::decode(req.exit_request_sig_hex.trim()).context("invalid exit_request_sig_hex")?;
    let req_sig = SchnorrSig::from_slice(&req_sig_bytes).context("invalid exit_request_sig")?;
    let exit_digest = compute_exit_request_hash(&manifest_hash, &requester, req.target_slot_epoch);
    Secp256k1::verification_only()
        .verify_schnorr(&req_sig, &Message::from_digest(exit_digest), &req_pk)
        .context("exit_request_sig verification failed")?;

    // Check existing lock first so idempotent retries succeed even once `target_slot_epoch` passes.
    let mut replacing_abandoned = false;
    let mut fence: Vec<u64> = vec![];
    if let Some(existing) = storage.get_exit_lock(&req.vtxo_outpoint) {
        let same_slot = existing.target_slot_epoch == req.target_slot_epoch
            && existing.manifest_hash_hex == hex::encode(manifest_hash);
        let same_requester = existing
            .requester_pubkey_hex
            .eq_ignore_ascii_case(&requester);
        // A retry, or the other party asking for the same slot: the lock stands as it is, unless
        // a `Cert_2` shows that the slot belongs to the other requester.
        if same_slot && (same_requester || !joining) {
            return Ok(existing);
        }
        let signed = storage.get_dispute_lock(&req.vtxo_outpoint).is_some();
        // With a `Cert_2`, a lock on a later slot, or on the same slot for the other requester,
        // gives way: the earliest slot wins (P2), a quorum holds the certified one, and this
        // Nostracle has signed nothing for its own. On the same slot a certified lock moves only
        // to a lower requester pubkey, so every move lowers (slot, uncertified, requester) and
        // honest Nostracles settle on one requester, even when a malicious peer locked the slot
        // for both parties (Antigravity's re-review of PR 39).
        let can_replace = may_replace_exit_lock(
            &existing,
            &requester,
            req.slot_interval_secs,
            req.oracle_quorum_threshold,
            existing_slot,
            signed,
            now,
        ) || (joining
            && !signed
            && ((!existing_slot.committed
                && !storage.is_committed(&req.vtxo_outpoint, existing.target_slot_epoch)
                && (existing.target_slot_epoch > req.target_slot_epoch
                    || (existing.target_slot_epoch == req.target_slot_epoch
                        && (!existing.certified
                            || requester
                                < existing.requester_pubkey_hex.trim().to_lowercase()))))
                // Part C: a committed slot is never left, but its lock joins the requester it
                // was committed for, so this Nostracle can co-sign that `Cert_2` (P4;
                // Antigravity's re-review of PR 43).
                || (existing.target_slot_epoch == req.target_slot_epoch
                    && storage
                        .committed_requester(&req.vtxo_outpoint, req.target_slot_epoch)
                        .is_some_and(|r| r == requester))));
        ensure!(
            can_replace,
            "vtxo_outpoint {} already locked to exit slot {} (requested {})",
            req.vtxo_outpoint,
            existing.target_slot_epoch,
            req.target_slot_epoch
        );
        replacing_abandoned = true;
        // part C: only a round fences
        if existing.target_slot_epoch != req.target_slot_epoch && existing_slot.by_round.is_none() {
            fence.push(existing.target_slot_epoch);
        }
    }

    // Slot timing rules for a brand-new (or replacement) exit request.
    ensure!(
        req.slot_interval_secs > 0 && req.target_slot_epoch.is_multiple_of(req.slot_interval_secs),
        "target_slot_epoch {} is not aligned to slot_interval_secs {}",
        req.target_slot_epoch,
        req.slot_interval_secs
    );
    // Draft 5, P5: a slot this Nostracle moved off, or let a peer's lock give way on, is never
    // locked again, also not with a `Cert_2`.
    ensure!(
        !storage.is_fenced(&req.vtxo_outpoint, req.target_slot_epoch),
        "slot {} of {} is fenced: this Nostracle moved off it and never signs it",
        req.target_slot_epoch,
        req.vtxo_outpoint
    );
    if joining {
        // a `Cert_2` may name a past slot, never one after the next
        let next = next_slot(now, req.slot_interval_secs);
        ensure!(
            req.target_slot_epoch <= next.saturating_add(req.slot_interval_secs),
            "target_slot_epoch {} is after the next slot {next} (oracle time {now})",
            req.target_slot_epoch
        );
        check_earliest_slot(
            req.target_slot_epoch,
            req.slot_interval_secs,
            now,
            &requester,
            req.oracle_quorum_threshold,
            peer_slots,
        )?;
    } else {
        check_next_slot(
            req.target_slot_epoch,
            req.slot_interval_secs,
            now,
            &requester,
            req.oracle_quorum_threshold,
            peer_slots,
        )?;
    }

    let lock = ExitRequestLock {
        contract_id: req.contract_id.clone(),
        vtxo_outpoint: req.vtxo_outpoint.trim().to_lowercase(),
        manifest_hash_hex: hex::encode(manifest_hash),
        oracle_pubkey_hex: own_hex,
        requester_pubkey_hex: requester,
        target_slot_epoch: req.target_slot_epoch,
        exit_request_sig_hex: req.exit_request_sig_hex.trim().to_lowercase(),
        locked_at: now,
        dispute_mode: req.dispute_mode.trim().to_lowercase(),
        near_ark_expiry,
        certified: joining,
    };
    // The peers' earlier slots passed `check_earliest_slot` only because they may give way: they
    // are fenced too, so a `Cert_2` built later from their records cannot bring them back.
    fence.extend(
        peer_slots
            .iter()
            .filter(|p| p.state.by_round.is_none())
            .map(|p| p.slot)
            .filter(|s| *s < req.target_slot_epoch),
    );
    fence.sort_unstable();
    fence.dedup();
    storage.fence_and_lock(&req.vtxo_outpoint, lock, replacing_abandoned, &fence)
}

fn slot_event_id(currency: &str, slot_epoch: u64) -> Result<String> {
    let fiat = Fiat::from_code(currency.trim())
        .with_context(|| format!("unsupported currency {currency}"))?;
    Ok(format!("{}-{slot_epoch}", fiat.pair()))
}

/// The quorum Nostracle and the price of one attestation proof for `slot_epoch`.
pub(crate) fn slot_proof_price(
    currency: &str,
    slot_epoch: u64,
    oracle_pubkeys_hex: &[String],
    proof: &SlotAttestationProof,
) -> Result<(String, u64)> {
    let expected_event_id = slot_event_id(currency, slot_epoch)?;
    let ann_ev = Event::from_json(&proof.announcement_event_json)
        .context("invalid slot announcement_event_json")?;
    let att_ev = Event::from_json(&proof.attestation_event_json)
        .context("invalid slot attestation_event_json")?;
    let ann = nip88::verify_announcement(&ann_ev).context("invalid slot kind:88 announcement")?;
    ensure!(
        ann.oracle_event.event_id == expected_event_id,
        "slot announcement event_id {} != expected {expected_event_id}",
        ann.oracle_event.event_id
    );
    ensure!(
        ann.oracle_event.event_maturity_epoch as u64 == slot_epoch,
        "slot announcement maturity {} != {slot_epoch}",
        ann.oracle_event.event_maturity_epoch
    );
    let (att, _signed_val) = nip88::verify_attestation(&att_ev, &ann_ev, &ann)
        .context("invalid slot kind:89 attestation")?;
    let oracle_hex = hex::encode(ann.oracle_public_key.serialize()).to_lowercase();
    ensure!(
        oracle_pubkeys_hex
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(&oracle_hex)),
        "slot attestation oracle {oracle_hex} is not in manifest oracle_pubkeys_hex"
    );
    let price_u64 = decode_attested_price(&att)?;
    ensure!(price_u64 > 0, "attested slot price must be > 0");
    Ok((oracle_hex, price_u64))
}

/// Verify Nostr `kind: 88` + `kind: 89` attestation proofs for `slot_epoch`, enforce anti-omission
/// & quorum rules, and return the exact deterministic slot settlement price `P_slot`.
#[allow(clippy::too_many_arguments)]
pub fn verify_slot_median_price(
    currency: &str,
    slot_epoch: u64,
    oracle_pubkeys_hex: &[String],
    threshold: u8,
    proofs: &[SlotAttestationProof],
    own_pubkey_hex: &str,
    own_attested_price: Option<u64>,
    now: u64,
) -> Result<f64> {
    ensure!(
        now >= slot_epoch,
        "target slot {slot_epoch} has not matured yet (oracle time {now})"
    );
    let expected_event_id = slot_event_id(currency, slot_epoch)?;
    let quorum_set: HashSet<String> = oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect();
    let total_oracles = quorum_set.len();
    let k = usize::from(threshold);
    ensure!(
        k >= 2 && total_oracles >= k,
        "invalid v6 quorum {k}/{total_oracles}"
    );

    let mut prices_by_oracle: BTreeMap<String, f64> = BTreeMap::new();
    for proof in proofs {
        let (oracle_hex, price_u64) =
            slot_proof_price(currency, slot_epoch, oracle_pubkeys_hex, proof)?;
        ensure!(
            prices_by_oracle
                .insert(oracle_hex.clone(), price_u64 as f64)
                .is_none(),
            "duplicate slot attestation for oracle {oracle_hex}"
        );
    }

    // Anti-omission rule 1: if this oracle itself attested the slot, it cannot be omitted.
    let own_low = own_pubkey_hex.trim().to_lowercase();
    if let Some(own_p) = own_attested_price {
        let submitted = prices_by_oracle.get(&own_low).copied().with_context(|| {
            format!("slot proof omits this oracle's own attestation for {expected_event_id}")
        })?;
        ensure!(
            (submitted - own_p as f64).abs() < 0.5,
            "submitted attestation price {submitted} differs from local DB {own_p}"
        );
    }

    // Anti-omission rule 2: during grace window (`now < slot_epoch + 60`), require all n oracles;
    // after grace, require at least k.
    let min_needed = if now < slot_epoch.saturating_add(SLOT_GRACE_SECS) {
        total_oracles
    } else {
        k
    };
    ensure!(
        prices_by_oracle.len() >= min_needed,
        "need at least {min_needed} slot attestations for {expected_event_id} (got {})",
        prices_by_oracle.len()
    );

    let mut sorted: Vec<f64> = prices_by_oracle.values().copied().collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    if sorted.len() == 2 {
        let mean = (sorted[0] + sorted[1]) / 2.0;
        let spread = (sorted[1] - sorted[0]).abs() / mean;
        ensure!(
            spread <= TWO_ORACLE_MAX_SPREAD,
            "two slot attestations disagree by {:.2}% (> {:.2}%): {:?}",
            spread * 100.0,
            TWO_ORACLE_MAX_SPREAD * 100.0,
            sorted
        );
        Ok(mean)
    } else {
        Ok(crate::price::median(&sorted))
    }
}

/// Key of a frozen slot set: currency, slot, threshold and the sorted quorum.
pub fn frozen_slot_key(
    currency: &str,
    slot_epoch: u64,
    oracle_pubkeys_hex: &[String],
    threshold: u8,
) -> String {
    let mut pks: Vec<String> = oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect();
    pks.sort();
    pks.dedup();
    format!(
        "{}|{slot_epoch}|{threshold}|{}",
        currency.trim().to_uppercase(),
        pks.join(",")
    )
}

/// The price of a slot for a signature, and the set to freeze once that signature is made.
#[derive(Debug, Clone)]
pub struct SlotPrice {
    pub price: f64,
    /// `(frozen_slot_key, proofs)` when no set was frozen for the slot yet.
    pub freeze: Option<(String, Vec<SlotAttestationProof>)>,
}

/// Draft 5, P1 (gap B): one price per slot, with no choice.
/// - Until `SLOT_GRACE_SECS` after the slot, only all `n` attestations price it. Their median is
///   one number, so honest Nostracles agree and nobody picks a subset.
/// - After that, the set given (the caller's proofs plus those found on the relays) is used.
/// - The set this Nostracle signs with is frozen for every contract with the same quorum
///   (`freeze_slot_price`), so later requests get the same price whatever they submit.
///
/// Nothing is stored here: the set is frozen only once a signature is made, so failed requests
/// cannot fill the storage.
#[allow(clippy::too_many_arguments)]
pub fn slot_price(
    currency: &str,
    slot_epoch: u64,
    oracle_pubkeys_hex: &[String],
    threshold: u8,
    proofs: &[SlotAttestationProof],
    own_pubkey_hex: &str,
    own_attested_price: Option<u64>,
    now: u64,
    storage: &FileStorage,
) -> Result<SlotPrice> {
    ensure!(
        now >= slot_epoch,
        "target slot {slot_epoch} has not matured yet (oracle time {now})"
    );
    let key = frozen_slot_key(currency, slot_epoch, oracle_pubkeys_hex, threshold);
    if let Some(frozen) = storage.get_frozen_slot(&key) {
        // The frozen set passed every check when it was frozen; it stays as it is, so neither
        // the grace nor this Nostracle's own later attestation reopens it.
        let price = verify_slot_median_price(
            currency,
            slot_epoch,
            oracle_pubkeys_hex,
            threshold,
            &frozen,
            own_pubkey_hex,
            None,
            now.max(slot_epoch.saturating_add(SLOT_GRACE_SECS)),
        )?;
        return Ok(SlotPrice {
            price,
            freeze: None,
        });
    }
    let price = verify_slot_median_price(
        currency,
        slot_epoch,
        oracle_pubkeys_hex,
        threshold,
        proofs,
        own_pubkey_hex,
        own_attested_price,
        now,
    )?;
    Ok(SlotPrice {
        price,
        freeze: Some((key, proofs.to_vec())),
    })
}

/// Freeze the set of `price` once a signature with it is made. Refused when another set was
/// frozen in the meantime: then this signature must not be handed out.
pub fn freeze_slot_price(storage: &FileStorage, price: &SlotPrice) -> Result<()> {
    if let Some((key, proofs)) = &price.freeze {
        let frozen = storage.freeze_slot(key, proofs.clone())?;
        ensure!(
            attestation_ids(&frozen) == attestation_ids(proofs),
            "another set of attestations was frozen for this slot; retry"
        );
    }
    Ok(())
}

/// The sorted `kind: 89` event ids of a set: the same set whatever its order or JSON layout.
fn attestation_ids(proofs: &[SlotAttestationProof]) -> Vec<String> {
    let mut ids: Vec<String> = proofs
        .iter()
        .map(|p| {
            Event::from_json(&p.attestation_event_json)
                .map(|ev| ev.id.to_hex())
                .unwrap_or_else(|_| p.attestation_event_json.clone())
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Public Nostr record (`kind: 8882`, tag `#x: outpoint`) for a Phase-1 exit request lock.
pub fn exit_request_record(_req: &ExitRequest, lock: &ExitRequestLock) -> (String, String) {
    lock_record(lock)
}

/// The `(outpoint, content)` of the `kind: 8882` record for `lock` (`exit_request_record`).
pub fn lock_record(lock: &ExitRequestLock) -> (String, String) {
    let outpoint = lock.vtxo_outpoint.clone();
    let content = serde_json::json!({
        "type": "p2pfiat-exit-request",
        "vtxo_outpoint": outpoint,
        "contract_id": lock.contract_id,
        "manifest_hash_hex": lock.manifest_hash_hex,
        "oracle_pubkey_hex": lock.oracle_pubkey_hex,
        "requester_pubkey_hex": lock.requester_pubkey_hex,
        "target_slot_epoch": lock.target_slot_epoch,
        "exit_request_sig_hex": lock.exit_request_sig_hex,
        "locked_at": lock.locked_at,
        "dispute_mode": lock.dispute_mode,
    });
    (outpoint, content.to_string())
}

/// The slot and requester of a peer's `kind: 8882` record (`exit_request_record`) for the
/// contract of `req`, written by `author_hex`. `None` unless it names this coin and this manifest, its requester is
/// the user or the LP, and it carries that requester's valid signature: a Nostracle cannot invent
/// a lock to block or move an exit.
pub fn peer_lock_record(
    req: &ExitRequest,
    author_hex: &str,
    content: &str,
) -> Option<(u64, String)> {
    lock_record_of(&manifest_view(req), author_hex, content)
}

/// `peer_lock_record` for the contract of a dispute request (or `manifest_view`).
pub fn lock_record_of(
    req: &DisputeRequest,
    author_hex: &str,
    content: &str,
) -> Option<(u64, String)> {
    let v: serde_json::Value = serde_json::from_str(content).ok()?;
    let field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.trim().to_lowercase())
    };
    if field("oracle_pubkey_hex")? != author_hex.trim().to_lowercase()
        || field("vtxo_outpoint")? != req.vtxo_outpoint.trim().to_lowercase()
    {
        return None;
    }
    let manifest_hash = compute_manifest_hash_v6_fields(req);
    if field("manifest_hash_hex")? != hex::encode(manifest_hash) {
        return None;
    }
    let requester = field("requester_pubkey_hex")?;
    if requester != req.user_pubkey_hex.trim().to_lowercase()
        && requester != req.lp_pubkey_hex.trim().to_lowercase()
    {
        return None;
    }
    let slot = v.get("target_slot_epoch").and_then(|x| x.as_u64())?;
    // v9: no honest Nostracle locks a slot for the long side during the term
    if slot < req.ends_at
        && crate::dispute::locked_long_key(req).is_some_and(|long| long == requester)
    {
        return None;
    }
    let pk = XOnlyPublicKey::from_slice(&hex::decode(&requester).ok()?).ok()?;
    let sig = SchnorrSig::from_slice(&hex::decode(field("exit_request_sig_hex")?).ok()?).ok()?;
    let digest = compute_exit_request_hash(&manifest_hash, &requester, slot);
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(digest), &pk)
        .ok()?;
    Some((slot, requester))
}

/// How many Nostracles must lock a slot before one signs a payout for it, or joins it late
/// (draft 5, P3): 2, or the threshold if that is higher.
pub fn cert_size(threshold: u8) -> usize {
    usize::from(threshold).max(2)
}

/// Draft 5, P3: the quorum Nostracles other than `own_hex` whose `kind: 8882` records in
/// `records` (Nostr event JSON) lock this coin to `slot` for `requester`. A record counts only
/// with a valid Nostr signature by its Nostracle and the requester's signature on the exit
/// request (`lock_record_of`); anything else is skipped.
///
/// Part C, 3.5: every valid record counts, however old. A slot is retired only by a fence, never
/// by a later record of the same peer (its `locked_at` is chosen by that peer): otherwise a
/// malicious peer could erase its part of a `Cert_2` after an honest Nostracle signed with it.
pub fn cert_peers(
    req: &DisputeRequest,
    slot: u64,
    requester: &str,
    own_hex: &str,
    records: &[String],
) -> BTreeSet<String> {
    let lock = (slot, requester.trim().to_lowercase());
    lock_holders(req, own_hex, records)
        .into_iter()
        .filter(|(_, locks)| locks.contains(&lock))
        .map(|(author, _)| author)
        .collect()
}

/// The `locked_at` a `kind: 8882` record states (0 if none).
pub fn record_locked_at(content: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| v.get("locked_at").and_then(|x| x.as_u64()))
        .unwrap_or(0)
}

/// Per quorum Nostracle other than `own_hex`, the (slot, requester) of all its valid
/// `kind: 8882` records in `records`.
pub fn lock_holders(
    req: &DisputeRequest,
    own_hex: &str,
    records: &[String],
) -> BTreeMap<String, BTreeSet<(u64, String)>> {
    let quorum: HashSet<String> = req
        .oracle_pubkeys_hex
        .iter()
        .map(|p| p.trim().to_lowercase())
        .collect();
    let own = own_hex.trim().to_lowercase();
    let mut by_peer: BTreeMap<String, BTreeSet<(u64, String)>> = BTreeMap::new();
    for json in records {
        let Ok(ev) = Event::from_json(json) else {
            continue;
        };
        if ev.kind != Kind::Custom(KIND_EXIT_REQUEST) || ev.verify().is_err() {
            continue;
        }
        let author = ev.pubkey.to_hex();
        if author == own || !quorum.contains(&author) {
            continue;
        }
        if let Some(lock) = lock_record_of(req, &author, &ev.content) {
            by_peer.entry(author).or_default().insert(lock);
        }
    }
    by_peer
}

/// Draft 5, P5: whether `content`, a `kind: 8881` record by quorum peer `author_hex`, shows that
/// the peer signed a payout of this coin for `slot` that an honest Nostracle could sign: its
/// signature on the sighash is valid, the lock records it carries make a `Cert_2` with its own
/// lock for the user or the LP, and the slot attestations it carries price the slot. Such a slot
/// is finished at its price (P4), so it never gives way. A malicious peer cannot fake this for
/// a slot that fewer than the threshold priced or locked.
pub fn peer_signed_slot(req: &DisputeRequest, author_hex: &str, content: &str, slot: u64) -> bool {
    let author = author_hex.trim().to_lowercase();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
        return false;
    };
    let field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.trim().to_lowercase())
            .unwrap_or_default()
    };
    if field("oracle_pubkey_hex") != author
        || field("vtxo_outpoint") != req.vtxo_outpoint.trim().to_lowercase()
        || v.get("target_slot_epoch").and_then(|x| x.as_u64()) != Some(slot)
    {
        return false;
    }
    let signed = (|| -> Option<()> {
        let pk = XOnlyPublicKey::from_slice(&hex::decode(&author).ok()?).ok()?;
        let digest: [u8; 32] = hex::decode(field("sighash_hex")).ok()?.try_into().ok()?;
        let sig = SchnorrSig::from_slice(&hex::decode(field("signature_hex")).ok()?).ok()?;
        Secp256k1::verification_only()
            .verify_schnorr(&sig, &Message::from_digest(digest), &pk)
            .ok()
    })();
    if signed.is_none() {
        return false;
    }
    // The signer's own record must be there, so either party can take the `Cert_2` from this
    // record and finish the slot at its price (P4): a slot that never gives way can always be
    // finished. The record is judged on the lock records it carries only (part C, 3.5): a later
    // record of a peer must not take back a `Cert_2` that a signature already used.
    let records: Vec<String> = v
        .get("lock_records")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or_default();
    let latest = lock_holders(req, "", &records);
    let need = cert_size(req.oracle_quorum_threshold);
    let certified = [&req.user_pubkey_hex, &req.lp_pubkey_hex].iter().any(|r| {
        let lock = (slot, r.trim().to_lowercase());
        latest.get(&author).is_some_and(|l| l.contains(&lock))
            && latest.values().filter(|l| l.contains(&lock)).count() >= need
    });
    if !certified {
        return false;
    }
    let proofs: Vec<SlotAttestationProof> = v
        .get("slot_attestations")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or_default();
    verify_slot_median_price(
        &req.currency,
        slot,
        &req.oracle_pubkeys_hex,
        req.oracle_quorum_threshold,
        &proofs,
        "",
        None,
        slot.saturating_add(SLOT_GRACE_SECS),
    )
    .is_ok()
}

/// The `kind: 8882` record that the Nostracle with secret key `[peer; 32]` publishes for its lock
/// of `req`, as signed Nostr event JSON: one part of a `Cert_2` in tests.
#[cfg(test)]
pub(crate) fn test_lock_record(req: &ExitRequest, peer: u8) -> String {
    use nostr_sdk::prelude::{EventBuilder, Keys};
    let peer_sk = SecretKey::from_slice(&[peer; 32]).unwrap();
    let lock = ExitRequestLock {
        contract_id: req.contract_id.clone(),
        vtxo_outpoint: req.vtxo_outpoint.trim().to_lowercase(),
        manifest_hash_hex: hex::encode(compute_manifest_hash_v6_fields(&manifest_view(req))),
        oracle_pubkey_hex: hex::encode(oracle_xonly(&peer_sk).serialize()),
        requester_pubkey_hex: req.requester_pubkey_hex.trim().to_lowercase(),
        target_slot_epoch: req.target_slot_epoch,
        exit_request_sig_hex: req.exit_request_sig_hex.trim().to_lowercase(),
        locked_at: req.target_slot_epoch.saturating_sub(60),
        dispute_mode: req.dispute_mode.trim().to_lowercase(),
        near_ark_expiry: false,
        certified: false,
    };
    let (_, content) = exit_request_record(req, &lock);
    let keys = Keys::parse(&hex::encode(peer_sk.secret_bytes())).unwrap();
    EventBuilder::new(Kind::Custom(KIND_EXIT_REQUEST), content)
        .sign_with_keys(&keys)
        .unwrap()
        .as_json()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dispute::{
        compute_manifest_hash, dispute_rpc_reply_locked, evaluate_and_sign_dispute_locked,
        DisputeRpcRequest,
    };
    use crate::nip88::{announcement_event, attestation_event};
    use kormir::bitcoin::absolute::LockTime;
    use kormir::bitcoin::consensus::serialize;
    use kormir::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP};
    use kormir::bitcoin::script::Builder;
    use kormir::bitcoin::secp256k1::Keypair;
    use kormir::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use kormir::bitcoin::taproot::{LeafVersion, TapLeafHash};
    use kormir::bitcoin::transaction::Version;
    use kormir::bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };
    use kormir::Oracle;
    use nostr_sdk::Keys;

    pub(crate) fn sk(b: u8) -> SecretKey {
        SecretKey::from_slice(&[b; 32]).unwrap()
    }

    fn kp(b: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &sk(b))
    }

    pub(crate) fn xhex(b: u8) -> String {
        hex::encode(kp(b).x_only_public_key().0.serialize())
    }

    fn p2tr_script(fill: u8) -> ScriptBuf {
        let mut bytes = vec![0x51, 0x20];
        bytes.extend_from_slice(&[fill; 32]);
        ScriptBuf::from_bytes(bytes)
    }

    fn v6_l1_leaf(party: u8, oa: u8, ob: u8) -> ScriptBuf {
        Builder::new()
            .push_int(((1 << 22) | 4) as i64)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&kp(party).x_only_public_key().0)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&kp(oa).x_only_public_key().0)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&kp(ob).x_only_public_key().0)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    fn sign_digest(signer: u8, digest: [u8; 32]) -> String {
        let secp = Secp256k1::new();
        hex::encode(
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &kp(signer))
                .as_ref(),
        )
    }

    pub(crate) fn make_v6_exit_request(
        side: &str,
        currency: &str,
        requester: u8,
        opened_at: u64,
        ends_at: u64,
        target_slot_epoch: u64,
    ) -> (ExitRequest, Vec<ScriptBuf>) {
        let outpoint = OutPoint::new(Txid::all_zeros(), 0);
        let leaves = vec![
            v6_l1_leaf(0x33, 0x21, 0x22),
            v6_l1_leaf(0x33, 0x21, 0x23),
            v6_l1_leaf(0x33, 0x22, 0x23),
            v6_l1_leaf(0x44, 0x21, 0x22),
            v6_l1_leaf(0x44, 0x21, 0x23),
            v6_l1_leaf(0x44, 0x22, 0x23),
        ];
        let leaf_hashes: Vec<String> = leaves
            .iter()
            .map(|l| TapLeafHash::from_script(l, LeafVersion::TapScript).to_string())
            .collect();
        let mut opks = vec![xhex(0x21), xhex(0x22), xhex(0x23)];
        opks.sort();
        let mut req = ExitRequest {
            contract_id: "pos-v6-1".into(),
            vtxo_outpoint: outpoint.to_string(),
            currency: currency.into(),
            side: side.into(),
            total_collateral_sats: 333_334,
            notional_fiat: 100.0,
            opened_at,
            funding_rate_bps_per_day: 3.0,
            user_pubkey_hex: xhex(0x33),
            lp_pubkey_hex: xhex(0x44),
            user_manifest_sig_hex: String::new(),
            lp_manifest_sig_hex: String::new(),
            vtxo_pk_script_hex: hex::encode(p2tr_script(0xaa).as_bytes()),
            dispute_script_hex: hex::encode(leaves[0].as_bytes()),
            user_payout_script_hex: hex::encode(p2tr_script(0x11).as_bytes()),
            lp_payout_script_hex: hex::encode(p2tr_script(0x22).as_bytes()),
            manifest_version: 6,
            dispute_leaf_hashes_hex: leaf_hashes,
            ends_at,
            user_ark_script_hex: hex::encode(p2tr_script(0x55).as_bytes()),
            lp_ark_script_hex: hex::encode(p2tr_script(0x66).as_bytes()),
            ark_server_pubkey_hex: xhex(0x77),
            slot_interval_secs: 600,
            oracle_quorum_threshold: 2,
            oracle_pubkeys_hex: opks,
            requester_pubkey_hex: xhex(requester),
            target_slot_epoch,
            exit_request_sig_hex: String::new(),
            dispute_mode: String::new(),
            early_exit_fee_bps: 0,
            opening_fee_bps: 0,
            fee_payer_role: "user".into(),
            exit_reserve_sats: 0,
            oracle_fee_sats: 0,
            oracle_payout_scripts: Vec::new(),
            wipeout_threshold_bps: DEFAULT_WIPEOUT_THRESHOLD_BPS,
            watchtower_bounty_sats: 0,
            watchtower_bounty_script_hex: String::new(),
            watchtower_fee_script_hex: String::new(),
            watchtower_start_at: 0,
            long_exit_delay_secs: 0,
            lock_records: Vec::new(),
        };
        let view = manifest_view(&req);
        let mhash = compute_manifest_hash(&view);
        req.user_manifest_sig_hex = sign_digest(0x33, mhash);
        req.lp_manifest_sig_hex = sign_digest(0x44, mhash);
        let ehash = compute_exit_request_hash(&mhash, &req.requester_pubkey_hex, target_slot_epoch);
        req.exit_request_sig_hex = sign_digest(requester, ehash);
        (req, leaves)
    }

    pub(crate) async fn make_slot_proof(
        oracle_sk_byte: u8,
        fiat: Fiat,
        slot_epoch: u64,
        price: i64,
    ) -> SlotAttestationProof {
        // a directory of its own: tests running side by side may make the same proof
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let oracle = Oracle::from_signing_key(storage, sk(oracle_sk_byte)).unwrap();
        let ev_id = format!("{}-{slot_epoch}", fiat.pair());
        let ann = oracle
            .create_numeric_event(
                ev_id.clone(),
                20,
                false,
                0,
                fiat.code().into(),
                slot_epoch as u32,
            )
            .await
            .unwrap();
        let att = oracle.sign_numeric_event(ev_id, price).await.unwrap();
        let keys = Keys::parse(&hex::encode(sk(oracle_sk_byte).secret_bytes())).unwrap();
        let ann_ev =
            announcement_event(&keys, &ann, &["wss://relay.example".into()], None).unwrap();
        let att_ev = attestation_event(&keys, &att, fiat.code(), ann_ev.id).unwrap();
        SlotAttestationProof {
            announcement_event_json: ann_ev.as_json(),
            attestation_event_json: att_ev.as_json(),
        }
    }

    #[test]
    fn v6_manifest_cross_language_vector() {
        let m = DisputeRequest {
            contract_id: "pos-vector-1".into(),
            vtxo_outpoint: format!("{}:0", "aa".repeat(32)),
            currency: "USD".into(),
            side: "short".into(),
            total_collateral_sats: 333_334,
            notional_fiat: 100.0,
            opened_at: 1_795_000_000,
            dispute_timestamp: 1_795_000_000,
            funding_rate_bps_per_day: 3.0,
            bounty_sats: 0,
            miner_fee_sats: 0,
            fee_paid_sats: 0,
            user_pubkey_hex: "11".repeat(32),
            lp_pubkey_hex: "22".repeat(32),
            user_manifest_sig_hex: String::new(),
            lp_manifest_sig_hex: String::new(),
            raw_tx_hex: String::new(),
            vtxo_pk_script_hex: format!("5120{}", "33".repeat(32)),
            dispute_script_hex: "51".into(),
            user_payout_script_hex: format!("5120{}", "44".repeat(32)),
            lp_payout_script_hex: format!("5120{}", "55".repeat(32)),
            sighash_hex: None,
            manifest_version: 6,
            dispute_leaf_hashes_hex: vec!["bb".repeat(32), "aa".repeat(32), "CC".repeat(32)],
            ends_at: 1_795_086_400,
            user_exit_sig_hex: None,
            party_sig_hex: None,
            user_ark_script_hex: format!("5120{}", "66".repeat(32)),
            lp_ark_script_hex: format!("5120{}", "77".repeat(32)),
            ark_server_pubkey_hex: "88".repeat(32),
            dispute_mode: String::new(),
            raw_ck_tx_hex: String::new(),
            checkpoint_tapscript_hex: String::new(),
            party_ark_sig_hex: None,
            party_ck_sig_hex: None,
            ark_sighash_hex: None,
            ck_sighash_hex: None,
            ark_stage: String::new(),
            final_ark_tx_b64: String::new(),
            slot_interval_secs: 600,
            oracle_quorum_threshold: 2,
            oracle_pubkeys_hex: vec!["cc".repeat(32), "aa".repeat(32), "BB".repeat(32)],
            target_slot_epoch: 0,
            slot_attestations: Vec::new(),
            early_exit_fee_bps: 0,
            opening_fee_bps: 0,
            fee_payer_role: "user".into(),
            exit_reserve_sats: 0,
            oracle_fee_sats: 0,
            oracle_payout_scripts: Vec::new(),
            wipeout_threshold_bps: DEFAULT_WIPEOUT_THRESHOLD_BPS,
            watchtower_bounty_sats: 0,
            watchtower_bounty_script_hex: String::new(),
            watchtower_fee_script_hex: String::new(),
            watchtower_start_at: 0,
            long_exit_delay_secs: 0,
            near_ark_expiry: false,
            lock_records: Vec::new(),
        };
        let digest = hex::encode(compute_manifest_hash_v6_fields(&m));
        assert_eq!(
            digest,
            "0b7fbd001c22d348872c741cd5084a5f5d2438fd7a5cc377e7a30500a81a4e59"
        );
    }

    #[test]
    fn phase1_side_authorization_and_slot_lock() {
        let dir = std::env::temp_dir().join(format!("nostracle-blind-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let now = opened + 600;
        let slot = ((now / 600) + 1) * 600; // 1_795_001_200

        // Long side (LP 0x44 when side="short") CANNOT request exit before ends_at unless Ark expiry < 24h.
        let (long_early, _) = make_v6_exit_request("short", "USD", 0x44, opened, ends_at, slot);
        let err = evaluate_and_lock_exit_request(
            &sk(0x21),
            &long_early,
            now,
            Some(now + 48 * 3600),
            &storage,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("only the short side"),
            "{err:#}"
        );

        // Short side (User 0x33) CAN request exit before ends_at.
        let (short_req, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot);
        let lock =
            evaluate_and_lock_exit_request(&sk(0x21), &short_req, now, None, &storage).unwrap();
        assert_eq!(lock.target_slot_epoch, slot);

        // Idempotent retry for the same slot succeeds even after slot passes.
        let lock2 =
            evaluate_and_lock_exit_request(&sk(0x21), &short_req, slot + 120, None, &storage)
                .unwrap();
        assert_eq!(lock2, lock);

        // Switching to a different slot is rejected.
        let (other_slot, _) =
            make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot + 600);
        let err = evaluate_and_lock_exit_request(&sk(0x21), &other_slot, now, None, &storage)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("already locked to exit slot"),
            "{err:#}"
        );

        // Long side CAN request early if Ark expiry < 24h away (fresh contract).
        let (mut long_expiring, _) =
            make_v6_exit_request("short", "USD", 0x44, opened, ends_at, slot);
        long_expiring.vtxo_outpoint = format!("{}:0", "bb".repeat(32));
        let view = manifest_view(&long_expiring);
        let mh = crate::dispute::compute_manifest_hash(&view);
        long_expiring.user_manifest_sig_hex = sign_digest(0x33, mh);
        long_expiring.lp_manifest_sig_hex = sign_digest(0x44, mh);
        long_expiring.exit_request_sig_hex =
            sign_digest(0x44, compute_exit_request_hash(&mh, &xhex(0x44), slot));
        evaluate_and_lock_exit_request(&sk(0x21), &long_expiring, now, Some(now + 3600), &storage)
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn phase2_exact_slot_settlement_and_zero_band() {
        let dir = std::env::temp_dir().join(format!("nostracle-blind-p2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_795_000_200u64; // 600s-aligned
        let ends_at = opened + 86_400;
        let now_p1 = opened + 43_200 - 300; // ~12h in
        let slot = ((now_p1 / 600) + 1) * 600; // exact opened + 43_200 (12h)

        let (exit_req, leaves) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &storage).unwrap();

        // Slot proofs at 60,000 / 60,100 / 59,900 EUR -> median = 60,000 EUR.
        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await;

        let mut dreq = manifest_view(&exit_req);
        dreq.lock_records = vec![test_lock_record(&exit_req, 0x22)];
        dreq.dispute_timestamp = slot;
        dreq.target_slot_epoch = slot;
        dreq.miner_fee_sats = 350;
        dreq.slot_attestations = vec![p1.clone(), p2.clone(), p3.clone()];

        // Accrued EUR yield for 12h at 3 bps/day on 100 EUR = 0.015 EUR -> user target = 100.015 EUR.
        let (u_sats, l_sats, accrued) =
            crate::dispute::compute_dispute_payouts(&dreq, 60_000.0).unwrap();
        assert!((accrued - 0.015).abs() < 1e-6);

        let build_l1_tx =
            |u: u64, l: u64, leaf_idx: usize, party_byte: u8| -> (DisputeRequest, Transaction) {
                let mut r = dreq.clone();
                let leaf = &leaves[leaf_idx];
                r.dispute_script_hex = hex::encode(leaf.as_bytes());
                let tx = Transaction {
                    version: Version::TWO,
                    lock_time: LockTime::ZERO,
                    input: vec![TxIn {
                        previous_output: OutPoint::new(Txid::all_zeros(), 0),
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::from_consensus((1 << 22) | 4),
                        witness: Witness::new(),
                    }],
                    output: vec![
                        TxOut {
                            value: Amount::from_sat(u),
                            script_pubkey: p2tr_script(0x11),
                        },
                        TxOut {
                            value: Amount::from_sat(l),
                            script_pubkey: p2tr_script(0x22),
                        },
                    ],
                };
                r.raw_tx_hex = hex::encode(serialize(&tx));
                let prev = TxOut {
                    value: Amount::from_sat(333_334),
                    script_pubkey: p2tr_script(0xaa),
                };
                let lh = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
                let sh = SighashCache::new(&tx)
                    .taproot_script_spend_signature_hash(
                        0,
                        &Prevouts::All(&[prev]),
                        lh,
                        TapSighashType::Default,
                    )
                    .unwrap();
                r.party_sig_hex = Some(sign_digest(party_byte, sh.to_byte_array()));
                (r, tx)
            };

        // 1. Even a 0.2% band shift (previously allowed under v5's 1% band!) MUST be rejected in v6!
        let (shifted, _) = build_l1_tx(u_sats + 330, l_sats - 330, 0, 0x33);
        let err =
            evaluate_and_sign_dispute_locked(&sk(0x21), &shifted, 0.0, 0, slot + 10, &storage)
                .unwrap_err();
        assert!(
            format!("{err:#}").contains("v6 exact payout mismatch"),
            "{err:#}"
        );

        // 2. Exact payout succeeds with all 3 slot proofs (even during the grace).
        let (exact_req, _) = build_l1_tx(u_sats, l_sats, 0, 0x33);
        // Draft 5, P3: no payout without the lock of a second Nostracle (`Cert_2`). Records of a
        // non-quorum key, of this Nostracle itself, for another slot, or altered do not count.
        let cert_err = |r: &DisputeRequest| {
            let err = evaluate_and_sign_dispute_locked(&sk(0x21), r, 0.0, 0, slot + 10, &storage)
                .unwrap_err();
            assert!(format!("{err:#}").contains("(Cert_2)"), "{err:#}");
        };
        let mut no_cert = exact_req.clone();
        no_cert.lock_records.clear();
        cert_err(&no_cert);
        let mut other_slot = exit_req.clone();
        other_slot.target_slot_epoch = slot + 600;
        let altered = test_lock_record(&exit_req, 0x22).replacen(
            &(slot - 60).to_string(),
            &(slot - 59).to_string(),
            1,
        );
        assert_ne!(altered, test_lock_record(&exit_req, 0x22));
        let mut bad_cert = exact_req.clone();
        bad_cert.lock_records = vec![
            test_lock_record(&exit_req, 0x55),
            test_lock_record(&exit_req, 0x21),
            test_lock_record(&other_slot, 0x22),
            altered,
            "not json".into(),
        ];
        cert_err(&bad_cert);
        // Part C: the slot committed for the other requester (another payout: it sets who pays the
        // fees) is never signed for this one; committed for this one, it is.
        let other = FileStorage::open(dir.join("other_requester.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &other).unwrap();
        other
            .commit_slot(&exit_req.vtxo_outpoint, slot, &xhex(0x44))
            .unwrap();
        let err =
            evaluate_and_sign_dispute_locked(&sk(0x21), &exact_req, 0.0, 0, slot + 10, &other)
                .unwrap_err();
        assert!(
            format!("{err:#}").contains("committed for requester"),
            "{err:#}"
        );
        assert!(other.get_dispute_lock(&exit_req.vtxo_outpoint).is_none());
        storage
            .commit_slot(&exit_req.vtxo_outpoint, slot, &xhex(0x33))
            .unwrap();
        let res =
            evaluate_and_sign_dispute_locked(&sk(0x21), &exact_req, 0.0, 0, slot + 10, &storage)
                .unwrap();
        assert_eq!(res.live_spot_price, 60_000.0);

        // Draft 5, P5: the signature record shows a peer that this slot was signed as an honest
        // Nostracle would: with its own lock record and a peer's (`Cert_2`), and the slot's
        // prices. Then the slot never gives way, and either party can finish it from the record.
        let mut signed_req = exact_req.clone();
        signed_req
            .lock_records
            .push(test_lock_record(&exit_req, 0x21));
        let (_, record) = crate::dispute::signature_record(&signed_req, &res);
        let signed =
            |rec: &str, author: u8, at: u64| peer_signed_slot(&exact_req, &xhex(author), rec, at);
        assert!(signed(&record, 0x21, slot));
        assert!(!signed(&record, 0x22, slot));
        assert!(!signed(&record, 0x21, slot + 600));
        let mut fake = res.clone();
        fake.signature_hex = res.signature_hex.replacen(&res.signature_hex[..2], "00", 1);
        let (_, fake_record) = crate::dispute::signature_record(&signed_req, &fake);
        assert!(!signed(&fake_record, 0x21, slot));
        // without the signer's own lock record (Antigravity's review of PR 40: a malicious
        // Nostracle could otherwise freeze any slot that one honest Nostracle locked)
        let (_, no_own) = crate::dispute::signature_record(&exact_req, &res);
        assert!(!signed(&no_own, 0x21, slot));
        // only its own record: no `Cert_2`
        let mut own_only = signed_req.clone();
        own_only.lock_records = vec![test_lock_record(&exit_req, 0x21)];
        let (_, own_only_record) = crate::dispute::signature_record(&own_only, &res);
        assert!(!signed(&own_only_record, 0x21, slot));
        // Part C, 3.5: a later record of the peer for another slot does not take back the
        // `Cert_2` the signature used; only the record itself is judged.
        let (moved_on, _) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot + 600);
        let mut later = signed_req.clone();
        later.lock_records.push(test_lock_record(&moved_on, 0x22));
        let (_, later_record) = crate::dispute::signature_record(&later, &res);
        assert!(signed(&later_record, 0x21, slot));
        let mut one_price = signed_req.clone();
        one_price.slot_attestations = vec![p1.clone()];
        let (_, one_price_record) = crate::dispute::signature_record(&one_price, &res);
        assert!(!signed(&one_price_record, 0x21, slot));

        // A fenced slot is never signed, even if a lock named it.
        let fenced = FileStorage::open(dir.join("events-fenced.json")).unwrap();
        let l =
            evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &fenced).unwrap();
        fenced
            .fence_and_lock(&exit_req.vtxo_outpoint, l, true, &[slot])
            .unwrap();
        let err =
            evaluate_and_sign_dispute_locked(&sk(0x21), &exact_req, 0.0, 0, slot + 10, &fenced)
                .unwrap_err();
        assert!(format!("{err:#}").contains("fenced"), "{err:#}");

        // Part C: nor is a slot that a peer says was fenced while this Nostracle was away, nor
        // one while another slot of the coin is committed. Without either, it is signed.
        let out = &exit_req.vtxo_outpoint;
        let sign = |name: &str, prepare: &dyn Fn(&FileStorage)| {
            let st = FileStorage::open(dir.join(name)).unwrap();
            evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &st).unwrap();
            prepare(&st);
            evaluate_and_sign_dispute_locked(&sk(0x21), &exact_req, 0.0, 0, slot + 10, &st)
        };
        let err = sign("events-doubt.json", &|st| {
            let reason = crate::round::Reason::SubQuorum;
            st.doubt_slot(crate::storage::StoredRound {
                key: crate::rounds::key_of(&manifest_view(&exit_req), slot, reason),
                outcome: crate::round::RoundOutcome::Fence,
                proof: vec![],
            })
            .unwrap();
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("was away"), "{err:#}");
        let err = sign("events-other.json", &|st| {
            st.commit_slot(out, slot + 600, &xhex(0x33)).unwrap();
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("is committed"), "{err:#}");
        sign("events-plain.json", &|_| ()).unwrap();
        // once signed, no later claim takes the payout away: it can be served again
        let st = FileStorage::open(dir.join("events-plain.json")).unwrap();
        st.doubt_slot(crate::storage::StoredRound {
            key: crate::rounds::key_of(
                &manifest_view(&exit_req),
                slot,
                crate::round::Reason::SubQuorum,
            ),
            outcome: crate::round::RoundOutcome::Fence,
            proof: vec![],
        })
        .unwrap();
        st.note_outage(slot, slot + 5_000, slot + 5_000).unwrap();
        assert!(st.is_caught_up(out, 0));
        evaluate_and_sign_dispute_locked(&sk(0x21), &exact_req, 0.0, 0, slot + 10, &st).unwrap();

        // 3. After the grace (1 h), 2-of-3 proofs (p1 + p2 -> mean 60,050 EUR) work and counterparty (LP 0x44) can also finish!
        let mut r2 = dreq.clone();
        r2.slot_attestations = vec![p1.clone(), p2.clone()];
        let (u2, l2, _) = crate::dispute::compute_dispute_payouts(&r2, 60_050.0).unwrap();
        let (mut lp_finish, _) = build_l1_tx(u2, l2, 3, 0x44); // leaf 3 is LP + O1 + O2
        lp_finish.slot_attestations = vec![p1, p2];
        // Fresh coin for LP-finish test
        let storage2 = FileStorage::open(dir.join("events2.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &storage2).unwrap();
        let rpc = DisputeRpcRequest {
            msg_type: "p2pfiat-rpc-req".into(),
            req_id: "r-v6".into(),
            method: "sign_dispute".into(),
            params: lp_finish.clone(),
        };
        let reply = dispute_rpc_reply_locked(
            &sk(0x21),
            &rpc,
            0.0,
            0,
            slot + SLOT_GRACE_SECS + 5,
            &storage2,
        );
        assert!(
            reply.ok,
            "LP should be able to finish short-locked exit after grace: {:?}",
            reply.error
        );
        assert_eq!(reply.result.unwrap().live_spot_price, 60_050.0);

        // 4. Optional early_exit_fee_bps: deducted before ends_at, zero at maturity, >100 bps refused.
        let mut with_fee = lp_finish.clone();
        with_fee.early_exit_fee_bps = 25;
        with_fee.dispute_timestamp = slot;
        let (u_fee, _, _) = crate::dispute::compute_dispute_payouts(&with_fee, 60_000.0).unwrap();
        let (u_nofee, _, _) =
            crate::dispute::compute_dispute_payouts(&lp_finish, 60_000.0).unwrap();
        assert!(
            u_fee < u_nofee,
            "early exit fee must reduce short target fiat before ends_at"
        );
        let mut at_end = with_fee.clone();
        at_end.dispute_timestamp = ends_at;
        let (u_end, _, accrued_end) =
            crate::dispute::compute_dispute_payouts(&at_end, 60_000.0).unwrap();
        let expected_end = (((100.0 + accrued_end) / 60_000.0) * 1e8).round() as u64;
        assert_eq!(u_end, expected_end);
        let mut over_cap = with_fee;
        over_cap.early_exit_fee_bps = 101;
        assert!(verify_v6_manifest_fields(&over_cap, None).is_err());

        // 5. Draft 5, P5: who may replace a lock on a slot5 that nobody settled.
        // After the term, so the LP (the long side) may request an exit too.
        let lock_now = ends_at;
        let slot5 = ((lock_now / 600) + 1) * 600;
        let (short_lock_req, _) =
            make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot5);
        let fence = slot5 + 600 + SLOT_FENCE_SECS;
        let lock_at = |name: &str| {
            let st = FileStorage::open(dir.join(name)).unwrap();
            evaluate_and_lock_exit_request(&sk(0x21), &short_lock_req, lock_now, None, &st)
                .unwrap();
            st
        };
        let next_slot = |t: u64| next_slot(t, 600);
        let relock_state = |party: u8, t: u64, st: &FileStorage, state: SlotState| {
            let (r, _) = make_v6_exit_request("short", "USD", party, opened, ends_at, next_slot(t));
            evaluate_and_lock_exit_request_with_peer_state(&sk(0x21), &r, t, None, st, state, &[])
        };
        let relock = |party: u8, t: u64, st: &FileStorage, prices: Option<usize>| {
            relock_state(party, t, st, SlotState::prices(prices))
        };

        // The counterparty: never for a slot that can be priced, or while its count is unknown ...
        let storage3 = lock_at("events3.json");
        assert!(relock(0x44, fence + 9_000, &storage3, Some(3)).is_err());
        assert!(relock(0x44, fence + 9_000, &storage3, Some(2)).is_err());
        assert!(relock(0x44, fence + 9_000, &storage3, None).is_err());
        // ... and for one that cannot, only after the slot, its interval and the fence.
        assert!(relock(0x44, fence - 1, &storage3, Some(1)).is_err());
        let replaced = relock(0x44, fence, &storage3, Some(1)).unwrap();
        assert_eq!(replaced.target_slot_epoch, next_slot(fence));
        assert_eq!(replaced.requester_pubkey_hex, xhex(0x44));

        // The requester: never for a slot5 that can be priced ...
        let storage4 = lock_at("events4.json");
        assert!(relock(0x33, slot5 + 7_200, &storage4, Some(2)).is_err());
        assert!(relock(0x33, slot5 + 7_200, &storage4, None).is_err());
        // ... and for one that cannot, only 2 hours after it.
        assert!(relock(
            0x33,
            slot5 + REQUESTER_REPLACE_AFTER_SECS - 1,
            &storage4,
            Some(1)
        )
        .is_err());
        let relocked = relock(
            0x33,
            slot5 + REQUESTER_REPLACE_AFTER_SECS,
            &storage4,
            Some(1),
        )
        .unwrap();
        assert_eq!(relocked.requester_pubkey_hex, xhex(0x33));

        // A priced slot that fewer than the threshold locked can never be signed by a quorum:
        // the counterparty may move it after the fence, the requester only after 2 hours.
        let storage6 = lock_at("events6.json");
        let sub_quorum = SlotState {
            prices: Some(2),
            locks: Some(1),
            signed: false,
            committed: false,
            by_round: None,
        };
        let full_quorum = SlotState {
            prices: Some(2),
            locks: Some(2),
            signed: false,
            committed: false,
            by_round: None,
        };
        let unknown = SlotState {
            prices: Some(2),
            locks: None,
            signed: false,
            committed: false,
            by_round: None,
        };
        assert!(relock_state(0x44, fence + 9_000, &storage6, full_quorum).is_err());
        assert!(relock_state(0x44, fence + 9_000, &storage6, unknown).is_err());
        assert!(relock_state(0x33, fence + 600, &storage6, sub_quorum).is_err());
        assert!(relock_state(0x44, fence - 1, &storage6, sub_quorum).is_err());
        // Draft 5, P5: a slot that a peer signed with a `Cert_2` and its prices never gives way.
        let signed_by_peer = SlotState {
            signed: true,
            ..sub_quorum
        };
        assert!(relock_state(0x44, fence + 9_000, &storage6, signed_by_peer).is_err());
        // Part C: neither does a committed slot.
        let committed = SlotState {
            committed: true,
            ..sub_quorum
        };
        assert!(relock_state(0x44, fence + 9_000, &storage6, committed).is_err());
        let moved = relock_state(0x44, fence, &storage6, sub_quorum).unwrap();
        assert_eq!(moved.requester_pubkey_hex, xhex(0x44));

        // The requester moves its own sub-quorum lock only 2 hours after the slot.
        let storage7 = lock_at("events7.json");
        let partial = SlotState {
            prices: Some(3),
            locks: Some(1),
            signed: false,
            committed: false,
            by_round: None,
        };
        assert!(relock_state(
            0x33,
            slot5 + REQUESTER_REPLACE_AFTER_SECS - 1,
            &storage7,
            partial
        )
        .is_err());
        assert!(relock_state(
            0x33,
            slot5 + REQUESTER_REPLACE_AFTER_SECS,
            &storage7,
            partial
        )
        .is_ok());

        // Nobody, once this Nostracle signed a payout for the coin.
        assert!(may_replace_exit_lock(
            &replaced,
            &xhex(0x33),
            600,
            2,
            SlotState::prices(Some(0)),
            false,
            slot5 + 9_000
        ));
        assert!(!may_replace_exit_lock(
            &replaced,
            &xhex(0x33),
            600,
            2,
            SlotState::prices(Some(0)),
            true,
            slot5 + 9_000
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_v7_exit_request(
        side: &str,
        currency: &str,
        requester: u8,
        opened_at: u64,
        ends_at: u64,
        target_slot_epoch: u64,
    ) -> (ExitRequest, Vec<ScriptBuf>) {
        let (mut req, leaves) = make_v6_exit_request(
            side,
            currency,
            requester,
            opened_at,
            ends_at,
            target_slot_epoch,
        );
        req.manifest_version = 7;
        req.opening_fee_bps = 10;
        req.fee_payer_role = "user".into();
        req.exit_reserve_sats = 5_000;
        req.oracle_fee_sats = 500;
        req.oracle_payout_scripts = vec![0x21u8, 0x22u8, 0x23u8]
            .into_iter()
            .map(|b| crate::dispute::OraclePayoutScript {
                pubkey_hex: xhex(b),
                l1_script_hex: hex::encode(p2tr_script(0x90 + b).as_bytes()),
                ark_script_hex: hex::encode(p2tr_script(0xc0 + b).as_bytes()),
            })
            .collect();
        req.wipeout_threshold_bps = 1_000;
        let view = manifest_view(&req);
        let mhash = compute_manifest_hash(&view);
        req.user_manifest_sig_hex = sign_digest(0x33, mhash);
        req.lp_manifest_sig_hex = sign_digest(0x44, mhash);
        let ehash = compute_exit_request_hash(&mhash, &req.requester_pubkey_hex, target_slot_epoch);
        req.exit_request_sig_hex = sign_digest(requester, ehash);
        (req, leaves)
    }

    #[test]
    fn phase1_v7_symmetrical_early_exit_and_near_ark_expiry_lock() {
        let dir =
            std::env::temp_dir().join(format!("nostracle-blind-v7-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let now = opened + 600;
        let slot = ((now / 600) + 1) * 600;

        // Symmetrical early exit (Measure #3): Long side (LP 0x44 when side="short") CAN request early exit in v7 even far from Ark expiry.
        let (long_early, _) = make_v7_exit_request("short", "USD", 0x44, opened, ends_at, slot);
        let lock_non_exp = evaluate_and_lock_exit_request(
            &sk(0x21),
            &long_early,
            now,
            Some(now + 48 * 3600),
            &storage,
        )
        .unwrap();
        assert!(!lock_non_exp.near_ark_expiry);

        // Fresh coin with Ark expiry < 24h away records near_ark_expiry = true in lock.
        let (mut short_exp, _) = make_v7_exit_request("short", "USD", 0x33, opened, ends_at, slot);
        short_exp.vtxo_outpoint = format!("{}:1", "cc".repeat(32));
        let view = manifest_view(&short_exp);
        let mh = compute_manifest_hash(&view);
        short_exp.user_manifest_sig_hex = sign_digest(0x33, mh);
        short_exp.lp_manifest_sig_hex = sign_digest(0x44, mh);
        short_exp.exit_request_sig_hex =
            sign_digest(0x33, compute_exit_request_hash(&mh, &xhex(0x33), slot));
        let lock_exp =
            evaluate_and_lock_exit_request(&sk(0x21), &short_exp, now, Some(now + 3_600), &storage)
                .unwrap();
        assert!(lock_exp.near_ark_expiry);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn phase2_v7_oracle_fees_fallback_leaf_and_spoof_guards() {
        let dir =
            std::env::temp_dir().join(format!("nostracle-blind-v7-p2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_796_000_200u64;
        let ends_at = opened + 86_400;
        let now_p1 = opened + 43_200 - 300;
        let slot = ((now_p1 / 600) + 1) * 600;

        // Lock Phase 1 as User (0x33) with Ark expiry far away (> 24h) => lock.near_ark_expiry = false.
        let (exit_req, leaves) = make_v7_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        let lock = evaluate_and_lock_exit_request(
            &sk(0x21),
            &exit_req,
            now_p1,
            Some(now_p1 + 72 * 3600),
            &storage,
        )
        .unwrap();
        assert!(!lock.near_ark_expiry);

        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_000).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 60_000).await;

        let mut dreq = manifest_view(&exit_req);
        dreq.lock_records = vec![test_lock_record(&exit_req, 0x22)];
        dreq.dispute_timestamp = slot;
        dreq.target_slot_epoch = slot;
        dreq.miner_fee_sats = 350;
        dreq.slot_attestations = vec![p1.clone(), p2.clone(), p3.clone()];

        let (u_sats, l_sats, _) =
            crate::dispute::compute_dispute_payouts_v7(&dreq, 60_000.0, &xhex(0x33), 2, false)
                .unwrap();

        let build_l1_v7_tx = |leaf_idx: usize,
                              party_byte: u8,
                              oracle_bytes: [u8; 2],
                              oracle_amt: u64,
                              u_val: u64,
                              l_val: u64|
         -> DisputeRequest {
            let mut r = dreq.clone();
            let leaf = &leaves[leaf_idx];
            r.dispute_script_hex = hex::encode(leaf.as_bytes());
            let mut sorted_oracles = oracle_bytes;
            sorted_oracles.sort_by_key(|b| xhex(*b));
            let mut outputs = vec![
                TxOut {
                    value: Amount::from_sat(u_val),
                    script_pubkey: p2tr_script(0x11),
                },
                TxOut {
                    value: Amount::from_sat(l_val),
                    script_pubkey: p2tr_script(0x22),
                },
            ];
            for b in sorted_oracles {
                outputs.push(TxOut {
                    value: Amount::from_sat(oracle_amt),
                    script_pubkey: p2tr_script(0x90 + b),
                });
            }
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::all_zeros(), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus((1 << 22) | 4),
                    witness: Witness::new(),
                }],
                output: outputs,
            };
            r.raw_tx_hex = hex::encode(serialize(&tx));
            let prev = TxOut {
                value: Amount::from_sat(333_334),
                script_pubkey: p2tr_script(0xaa),
            };
            let lh = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
            let sh = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(&[prev]),
                    lh,
                    TapSighashType::Default,
                )
                .unwrap();
            r.party_sig_hex = Some(sign_digest(party_byte, sh.to_byte_array()));
            r
        };

        // Negative 1: Client spoofing `req.near_ark_expiry = true` cannot bypass `lock.near_ark_expiry = false`.
        let (u_spoof, l_spoof, _) =
            crate::dispute::compute_dispute_payouts_v7(&dreq, 60_000.0, &xhex(0x33), 2, true)
                .unwrap();
        let mut spoofed_req = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 500, u_spoof, l_spoof);
        spoofed_req.near_ark_expiry = true;
        let err =
            evaluate_and_sign_dispute_locked(&sk(0x21), &spoofed_req, 0.0, 0, slot + 10, &storage)
                .unwrap_err();
        assert!(
            format!("{err:#}").contains("v7 exact payout mismatch"),
            "{err:#}"
        );

        // Negative 2: Underpaid oracle fee output (499 instead of 500) rejected.
        let bad_fee = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 499, u_sats, l_sats + 2);
        assert!(
            evaluate_and_sign_dispute_locked(&sk(0x21), &bad_fee, 0.0, 0, slot + 10, &storage)
                .is_err()
        );

        // Positive 1: Sign primary leaf 0 (User + 0x21 + 0x22).
        let primary = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 500, u_sats, l_sats);
        let res1 =
            evaluate_and_sign_dispute_locked(&sk(0x21), &primary, 0.0, 0, slot + 10, &storage)
                .unwrap();
        assert_eq!(res1.user_payout_sats, u_sats);

        // Positive 2: Round-2 fallback leaf signing with the frozen slot set, using leaf 1 (User + 0x21 + 0x23) with same payouts!
        let mut fallback = build_l1_v7_tx(1, 0x33, [0x21, 0x23], 500, u_sats, l_sats);
        fallback.slot_attestations = vec![p1.clone(), p3.clone()];
        let res2 =
            evaluate_and_sign_dispute_locked(&sk(0x21), &fallback, 0.0, 0, slot + 65, &storage)
                .unwrap();
        assert_ne!(res2.sighash_hex, res1.sighash_hex);
        assert_eq!(res2.user_payout_sats, u_sats);

        // Negative 3: Cherry-picking a different user/LP payout on fallback leaf is refused.
        let mut cherry = build_l1_v7_tx(1, 0x33, [0x21, 0x23], 500, u_sats + 10, l_sats - 10);
        cherry.slot_attestations = vec![p1, p3];
        let err = evaluate_and_sign_dispute_locked(&sk(0x21), &cherry, 0.0, 0, slot + 65, &storage)
            .unwrap_err();
        assert!(format!("{err:#}").contains("already signed"), "{err:#}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn phase2_v8_pays_the_agreed_bounty_on_every_leaf() {
        let dir =
            std::env::temp_dir().join(format!("nostracle-blind-v8-p2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_797_000_000u64;
        let ends_at = opened + 86_400;
        let now_p1 = opened + 43_200 - 300;
        let slot = ((now_p1 / 600) + 1) * 600;

        // Lock Phase 1 as User (0x33) with Ark expiry far away (> 24h) => lock.near_ark_expiry = false.
        let (mut exit_req, leaves) =
            make_v7_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        exit_req.manifest_version = 8;
        exit_req.watchtower_bounty_sats = 3_333;
        exit_req.watchtower_bounty_script_hex = hex::encode(p2tr_script(0xd1).as_bytes());
        exit_req.watchtower_fee_script_hex = hex::encode(p2tr_script(0xd2).as_bytes());
        exit_req.watchtower_start_at = opened + 5 * 86_400;
        let mhash = compute_manifest_hash(&manifest_view(&exit_req));
        exit_req.user_manifest_sig_hex = sign_digest(0x33, mhash);
        exit_req.lp_manifest_sig_hex = sign_digest(0x44, mhash);
        exit_req.exit_request_sig_hex =
            sign_digest(0x33, compute_exit_request_hash(&mhash, &xhex(0x33), slot));
        let lock = evaluate_and_lock_exit_request(
            &sk(0x21),
            &exit_req,
            now_p1,
            Some(now_p1 + 72 * 3600),
            &storage,
        )
        .unwrap();
        assert!(!lock.near_ark_expiry);

        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_000).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 60_000).await;

        let mut dreq = manifest_view(&exit_req);
        dreq.lock_records = vec![test_lock_record(&exit_req, 0x22)];
        dreq.dispute_timestamp = slot;
        dreq.target_slot_epoch = slot;
        dreq.miner_fee_sats = 350;
        dreq.bounty_sats = 3_333;
        dreq.slot_attestations = vec![p1.clone(), p2.clone(), p3.clone()];

        let (u_sats, l_sats, _) =
            crate::dispute::compute_dispute_payouts_v7(&dreq, 60_000.0, &xhex(0x33), 2, false)
                .unwrap();

        let build_l1_v7_tx = |leaf_idx: usize,
                              party_byte: u8,
                              oracle_bytes: [u8; 2],
                              bounty_fill: u8,
                              u_val: u64,
                              l_val: u64|
         -> DisputeRequest {
            let mut r = dreq.clone();
            let leaf = &leaves[leaf_idx];
            r.dispute_script_hex = hex::encode(leaf.as_bytes());
            let mut sorted_oracles = oracle_bytes;
            sorted_oracles.sort_by_key(|b| xhex(*b));
            let mut outputs = vec![
                TxOut {
                    value: Amount::from_sat(u_val),
                    script_pubkey: p2tr_script(0x11),
                },
                TxOut {
                    value: Amount::from_sat(l_val),
                    script_pubkey: p2tr_script(0x22),
                },
                TxOut {
                    value: Amount::from_sat(3_333),
                    script_pubkey: p2tr_script(bounty_fill),
                },
            ];
            for b in sorted_oracles {
                outputs.push(TxOut {
                    value: Amount::from_sat(500),
                    script_pubkey: p2tr_script(0x90 + b),
                });
            }
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::all_zeros(), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus((1 << 22) | 4),
                    witness: Witness::new(),
                }],
                output: outputs,
            };
            r.raw_tx_hex = hex::encode(serialize(&tx));
            let prev = TxOut {
                value: Amount::from_sat(333_334),
                script_pubkey: p2tr_script(0xaa),
            };
            let lh = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
            let sh = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(&[prev]),
                    lh,
                    TapSighashType::Default,
                )
                .unwrap();
            r.party_sig_hex = Some(sign_digest(party_byte, sh.to_byte_array()));
            r
        };

        // a bounty to another address, or of another size
        let stolen = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 0xd9, u_sats, l_sats);
        let mut resized = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 0xd1, u_sats, l_sats);
        resized.bounty_sats = 3_000;
        for bad in [stolen, resized] {
            assert!(
                evaluate_and_sign_dispute_locked(&sk(0x21), &bad, 0.0, 0, slot + 10, &storage)
                    .is_err()
            );
        }
        let primary = build_l1_v7_tx(0, 0x33, [0x21, 0x22], 0xd1, u_sats, l_sats);
        let res =
            evaluate_and_sign_dispute_locked(&sk(0x21), &primary, 0.0, 0, slot + 10, &storage)
                .unwrap();
        assert_eq!(res.bounty_sats, 3_333);

        // another leaf pays other oracles, but the same bounty to the same address
        let mut stolen = build_l1_v7_tx(1, 0x33, [0x21, 0x23], 0xd9, u_sats, l_sats);
        stolen.slot_attestations = vec![p1.clone(), p3.clone()];
        assert!(
            evaluate_and_sign_dispute_locked(&sk(0x21), &stolen, 0.0, 0, slot + 65, &storage)
                .is_err()
        );
        let mut fallback = build_l1_v7_tx(1, 0x33, [0x21, 0x23], 0xd1, u_sats, l_sats);
        fallback.slot_attestations = vec![p1, p3];
        evaluate_and_sign_dispute_locked(&sk(0x21), &fallback, 0.0, 0, slot + 65, &storage)
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GAP A, closed by draft 5 P2. 45 s before slot S, only S can be locked: a requester can no
    /// longer lock N1 on S and N2 on S + 600 and complete the better one with a malicious N3. In
    /// the last 5 s before S closes, S + 600 is accepted too, unless a peer already locked S.
    #[test]
    fn gap_a_only_the_next_slot_can_be_locked() {
        let dir = std::env::temp_dir().join(format!("nostracle-gap-a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n1 = FileStorage::open(dir.join("n1.json")).unwrap();
        let n2 = FileStorage::open(dir.join("n2.json")).unwrap();
        let n3 = FileStorage::open(dir.join("n3.json")).unwrap();
        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let slot = ((opened + 6_000) / 600) * 600;
        let now = slot - 45;

        let (req_s, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot);
        let (req_next, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot + 600);
        let l1 = evaluate_and_lock_exit_request(&sk(0x21), &req_s, now, None, &n1).unwrap();
        assert_eq!(l1.target_slot_epoch, slot);
        let err = evaluate_and_lock_exit_request(&sk(0x22), &req_next, now, None, &n2).unwrap_err();
        assert!(
            format!("{err:#}").contains("is not the next slot"),
            "{err:#}"
        );

        // Clock tolerance: 33 s before S, S + 600 is accepted for a requester whose clock runs
        // ahead, but not once a peer locked the coin to S.
        let late = slot - MIN_SLOT_LEAD_SECS - 3;
        let peer_on = |slot: u64, prices: Option<usize>| PeerSlot {
            slot,
            requester: xhex(0x33),
            state: SlotState::prices(prices),
        };
        let lock_next = |st: &FileStorage, peers: &[PeerSlot]| {
            evaluate_and_lock_exit_request_with_peer_state(
                &sk(0x22),
                &req_next,
                late,
                None,
                st,
                SlotState::default(),
                peers,
            )
        };
        let err = lock_next(&n2, &[peer_on(slot, None)]).unwrap_err();
        assert!(
            format!("{err:#}").contains("the earliest slot wins"),
            "{err:#}"
        );
        assert_eq!(lock_next(&n3, &[]).unwrap().target_slot_epoch, slot + 600);
        // S itself stays open until its lead drops below 30 s; the tolerance starts 35 s before.
        let who = xhex(0x33);
        assert!(check_next_slot(slot, 600, late, &who, 2, &[]).is_ok());
        assert!(check_next_slot(slot, 600, slot - MIN_SLOT_LEAD_SECS + 1, &who, 2, &[]).is_err());
        assert!(check_next_slot(slot + 600, 600, slot - 35, &who, 2, &[]).is_ok());
        assert!(check_next_slot(slot + 600, 600, slot - 36, &who, 2, &[]).is_err());

        // Once S is near or past, S + 600 is the next slot. A requester that locked a peer on S
        // cannot take it after seeing the price of S: the peer's lock counts as an own lock.
        let req_s2 = |t: u64| {
            make_v6_exit_request("short", "USD", 0x33, opened, ends_at, next_slot(t, 600)).0
        };
        let n4 = FileStorage::open(dir.join("n4.json")).unwrap();
        let after_s = slot + 5;
        let err = evaluate_and_lock_exit_request_with_peer_state(
            &sk(0x22),
            &req_s2(after_s),
            after_s,
            None,
            &n4,
            SlotState::default(),
            &[peer_on(slot, Some(3))],
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("the earliest slot wins"),
            "{err:#}"
        );
        // Only where its own lock could move (P5): a slot that can never be priced, after 2 h.
        let later = slot + REQUESTER_REPLACE_AFTER_SECS;
        let lock_later = |prices: Option<usize>| {
            evaluate_and_lock_exit_request_with_peer_state(
                &sk(0x22),
                &req_s2(later),
                later,
                None,
                &n4,
                SlotState::default(),
                &[peer_on(slot, prices)],
            )
        };
        assert!(lock_later(Some(2)).is_err());
        assert!(lock_later(Some(1)).is_ok());

        // A request that reached N1 just before S closed and the others just after leaves one
        // lock on a priced S. The requester itself may move on 2 hours after S, not before.
        let lock_partial = |t: u64, locks: Option<usize>| {
            let st = FileStorage::open(dir.join(format!("p{t}-{locks:?}.json"))).unwrap();
            evaluate_and_lock_exit_request_with_peer_state(
                &sk(0x22),
                &req_s2(t),
                t,
                None,
                &st,
                SlotState::default(),
                &[PeerSlot {
                    slot,
                    requester: xhex(0x33),
                    state: SlotState {
                        prices: Some(3),
                        locks,
                        signed: false,
                        committed: false,
                        by_round: None,
                    },
                }],
            )
        };
        assert!(lock_partial(later - 1, Some(1)).is_err());
        assert!(lock_partial(later, Some(2)).is_err());
        assert!(lock_partial(later, None).is_err());
        assert!(lock_partial(later, Some(1)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GAP B, closed by draft 5 P1. After the grace a caller still chooses which attestations it
    /// submits, but the first set N1 signs with is frozen. With prices 60,000 / 60,100 / 59,900,
    /// N1 gives one price for the slot, whatever subset comes later.
    #[tokio::test]
    async fn gap_b_one_price_per_slot() {
        let dir = std::env::temp_dir().join(format!("nostracle-gap-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n1 = FileStorage::open(dir.join("n1.json")).unwrap();
        let slot = 1_795_050_000u64;
        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await;
        let mut opks = vec![xhex(0x21), xhex(0x22), xhex(0x23)];
        opks.sort();
        let after_grace = slot + SLOT_GRACE_SECS + 1;
        // pricing, then freezing as a signature does
        let sign_at = |st: &FileStorage, proofs: &[SlotAttestationProof], t: u64| {
            let sp = slot_price(
                "EUR",
                slot,
                &opks,
                2,
                proofs,
                &xhex(0x21),
                Some(60_000),
                t,
                st,
            )?;
            freeze_slot_price(st, &sp)?;
            anyhow::Ok(sp.price)
        };
        let price = |proofs: &[SlotAttestationProof], t: u64| sign_at(&n1, proofs, t);
        // Pricing alone stores nothing.
        let sp = slot_price(
            "EUR",
            slot,
            &opks,
            2,
            &[p1.clone(), p2.clone()],
            &xhex(0x21),
            Some(60_000),
            after_grace,
            &n1,
        )
        .unwrap();
        assert!(sp.freeze.is_some());
        assert!(n1
            .get_frozen_slot(&frozen_slot_key("EUR", slot, &opks, 2))
            .is_none());
        // Not before the slot, also not once it is frozen.
        assert!(slot_price(
            "EUR",
            slot,
            &opks,
            2,
            &[p1.clone(), p2.clone()],
            &xhex(0x21),
            Some(60_000),
            slot - 10,
            &n1
        )
        .is_err());
        // A subset that omits this Nostracle's own price is refused, and freezes nothing.
        assert!(price(&[p2.clone(), p3.clone()], after_grace).is_err());
        // The first valid set freezes the slot ...
        assert_eq!(
            price(&[p1.clone(), p2.clone()], after_grace).unwrap(),
            60_050.0
        );
        // ... and later subsets, the full set included, get the same price.
        assert_eq!(
            price(&[p1.clone(), p3.clone()], after_grace).unwrap(),
            60_050.0
        );
        assert_eq!(
            price(&[p1.clone(), p2.clone(), p3.clone()], after_grace).unwrap(),
            60_050.0
        );
        // Another quorum or currency has its own slot set.
        let mut other = opks.clone();
        other.push(xhex(0x24));
        assert_ne!(
            frozen_slot_key("EUR", slot, &opks, 2),
            frozen_slot_key("EUR", slot, &other, 2)
        );
        assert_ne!(
            frozen_slot_key("EUR", slot, &opks, 2),
            frozen_slot_key("USD", slot, &opks, 2)
        );
        assert!(price(&[p1.clone(), p2.clone()], slot + 1).is_ok());
        // The same set in another order is the same set.
        let same = SlotPrice {
            price: 60_050.0,
            freeze: Some((
                frozen_slot_key("EUR", slot, &opks, 2),
                vec![p2.clone(), p1.clone()],
            )),
        };
        assert!(freeze_slot_price(&n1, &same).is_ok());
        let other = SlotPrice {
            price: 60_000.0,
            freeze: Some((
                frozen_slot_key("EUR", slot, &opks, 2),
                vec![p1.clone(), p2.clone(), p3.clone()],
            )),
        };
        assert!(freeze_slot_price(&n1, &other).is_err());
        // During the grace (1 h) the first set must hold all three, so honest Nostracles agree.
        let n1b = FileStorage::open(dir.join("n1b.json")).unwrap();
        let early = |proofs: &[SlotAttestationProof], t: u64| sign_at(&n1b, proofs, t);
        assert!(early(&[p1.clone(), p2.clone()], slot + 10).is_err());
        assert!(early(&[p1.clone(), p2.clone()], slot + SLOT_GRACE_SECS - 1).is_err());
        assert_eq!(
            early(&[p1.clone(), p2.clone(), p3], slot + 10).unwrap(),
            60_000.0
        );
        assert_eq!(early(&[p1, p2], after_grace).unwrap(), 60_000.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_lock_records_must_be_signed_by_a_party() {
        let dir = std::env::temp_dir().join(format!("nostracle-peer-rec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let st = FileStorage::open(dir.join("events.json")).unwrap();
        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let now_lock = ends_at + 100;
        let slot = ((now_lock / 600) + 1) * 600;
        let (req, _) = make_v6_exit_request("short", "USD", 0x44, opened, ends_at, slot);
        let lock = evaluate_and_lock_exit_request(&sk(0x21), &req, now_lock, None, &st).unwrap();
        let (_, content) = exit_request_record(&req, &lock);
        assert_eq!(
            peer_lock_record(&req, &xhex(0x21), &content),
            Some((slot, xhex(0x44)))
        );

        // Another author, another contract, or a record without the requester's signature.
        assert_eq!(peer_lock_record(&req, &xhex(0x22), &content), None);
        let (other, _) = make_v6_exit_request("short", "EUR", 0x44, opened, ends_at, slot);
        assert_eq!(peer_lock_record(&other, &xhex(0x21), &content), None);
        let mut v: serde_json::Value = serde_json::from_str(&content).unwrap();
        v["target_slot_epoch"] = serde_json::json!(slot + 600);
        assert_eq!(peer_lock_record(&req, &xhex(0x21), &v.to_string()), None);
        let mut v: serde_json::Value = serde_json::from_str(&content).unwrap();
        v["requester_pubkey_hex"] = serde_json::json!(xhex(0x21));
        assert_eq!(peer_lock_record(&req, &xhex(0x21), &v.to_string()), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GAP C, closed by draft 5 P5. The LP locks S at N1 and N2 (k = 2 locks). N2 misses S, and
    /// the malicious N3 withholds its attestation, so only N1's price exists and N1 cannot sign.
    /// The slot no longer stays locked for ever:
    /// - the user (counterparty) moves N1 to a new slot once S, its interval and the fence passed;
    /// - the LP (requester) may do so only one hour after S, and only because S cannot be priced.
    #[tokio::test]
    async fn gap_c_a_slot_with_one_price_gives_way() {
        let dir = std::env::temp_dir().join(format!("nostracle-gap-c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let now_lock = ends_at + 100;
        let slot = ((now_lock / 600) + 1) * 600;
        let (lp_req, _) = make_v6_exit_request("short", "USD", 0x44, opened, ends_at, slot);
        let locked = |name: &str| {
            let st = FileStorage::open(dir.join(name)).unwrap();
            evaluate_and_lock_exit_request(&sk(0x21), &lp_req, now_lock, None, &st).unwrap();
            st
        };

        // N1 cannot price S with only its own attestation.
        let mut opks = vec![xhex(0x21), xhex(0x22), xhex(0x23)];
        opks.sort();
        let p1 = make_slot_proof(0x21, Fiat::Usd, slot, 60_000).await;
        let err = verify_slot_median_price(
            "USD",
            slot,
            &opks,
            2,
            &[p1],
            &xhex(0x21),
            Some(60_000),
            slot + 3_600,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("need at least 2"), "{err:#}");

        let relock = |party: u8, t: u64, st: &FileStorage| {
            let next = next_slot(t, 600);
            let (r, _) = make_v6_exit_request("short", "USD", party, opened, ends_at, next);
            evaluate_and_lock_exit_request_with_peer_state(
                &sk(0x21),
                &r,
                t,
                None,
                st,
                SlotState::prices(Some(1)),
                &[],
            )
        };
        // The user, at once after the fence.
        let n1 = locked("n1.json");
        let fence = slot + 600 + SLOT_FENCE_SECS;
        assert!(relock(0x33, fence - 1, &n1).is_err());
        assert_eq!(
            relock(0x33, fence, &n1).unwrap().requester_pubkey_hex,
            xhex(0x33)
        );
        // The LP, only after an hour.
        let n1b = locked("n1b.json");
        let err = relock(0x44, fence, &n1b).unwrap_err();
        assert!(
            format!("{err:#}").contains("already locked to exit slot"),
            "{err:#}"
        );
        let hour = slot + REQUESTER_REPLACE_AFTER_SECS;
        assert_eq!(
            relock(0x44, hour, &n1b).unwrap().requester_pubkey_hex,
            xhex(0x44)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GAP D, closed by draft 5 P8. An Ark stage-1 signature stores a dispute lock with the arkTx
    /// id (`offchain.rs`, `sign_ark_stage`). If stage 2 never happens and the coin goes onchain,
    /// the L1 payout of the same slot now replaces that lock, at the price frozen in it. A lock
    /// whose checkpoint was released still blocks. The test puts such locks in place directly; it
    /// does not run a real Ark stage 1, nor the chain check of `oracle.rs`.
    #[tokio::test]
    async fn gap_d_ark_stage_one_lock_gives_way_to_the_l1_exit() {
        let dir = std::env::temp_dir().join(format!("nostracle-gap-d-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scratch = FileStorage::open(dir.join("scratch.json")).unwrap();
        let opened = 1_795_100_400u64;
        let ends_at = opened + 86_400;
        let now_p1 = opened + 43_200 - 300;
        let slot = ((now_p1 / 600) + 1) * 600;
        let (exit_req, leaves) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &scratch).unwrap();

        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await;
        let mut r = manifest_view(&exit_req);
        r.lock_records = vec![test_lock_record(&exit_req, 0x22)];
        r.dispute_timestamp = slot;
        r.target_slot_epoch = slot;
        r.miner_fee_sats = 350;
        r.slot_attestations = vec![p1, p2, p3];
        let (u, l, _) = crate::dispute::compute_dispute_payouts(&r, 60_000.0).unwrap();
        let leaf = &leaves[0];
        r.dispute_script_hex = hex::encode(leaf.as_bytes());
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus((1 << 22) | 4),
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(u),
                    script_pubkey: p2tr_script(0x11),
                },
                TxOut {
                    value: Amount::from_sat(l),
                    script_pubkey: p2tr_script(0x22),
                },
            ],
        };
        r.raw_tx_hex = hex::encode(serialize(&tx));
        let prev = TxOut {
            value: Amount::from_sat(333_334),
            script_pubkey: p2tr_script(0xaa),
        };
        let lh = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
        let sh = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[prev]),
                lh,
                TapSighashType::Default,
            )
            .unwrap();
        r.party_sig_hex = Some(sign_digest(0x33, sh.to_byte_array()));

        // The L1 exit on its own is fine.
        let l1_res =
            evaluate_and_sign_dispute_locked(&sk(0x21), &r, 0.0, 0, slot + 10, &scratch).unwrap();

        // At N1, an Ark stage-1 lock for the same coin exists first, with the arkTx id.
        let ark_lock = |price: f64, ck: &str| {
            let mut l = l1_res.clone();
            l.txid_hex = "ab".repeat(32);
            l.sighash_hex = "cd".repeat(32);
            l.ark_signature_hex = "ef".repeat(64);
            l.ck_signature_hex = ck.to_string();
            l.ark_stage_one = ck.is_empty();
            l.live_spot_price = price;
            l
        };
        let at_n = |name: &str, lock: crate::dispute::DisputeResponse| {
            let st = FileStorage::open(dir.join(name)).unwrap();
            evaluate_and_lock_exit_request(&sk(0x21), &exit_req, now_p1, None, &st).unwrap();
            st.record_dispute_lock(&exit_req.vtxo_outpoint, lock)
                .unwrap();
            st
        };

        // Stage 1 only: the L1 payout replaces the lock, at the same price.
        let n1 = at_n("n1-stage1.json", ark_lock(60_000.0, ""));
        assert!(crate::dispute::is_first_signature(&sk(0x21), &r, slot + 10, &n1).unwrap());
        let res = evaluate_and_sign_dispute_locked(&sk(0x21), &r, 0.0, 0, slot + 10, &n1).unwrap();
        assert_eq!(res.txid_hex, l1_res.txid_hex);
        assert_eq!(
            n1.get_dispute_lock(&exit_req.vtxo_outpoint)
                .unwrap()
                .txid_hex,
            l1_res.txid_hex
        );
        // From then on the coin is bound to that L1 payout.
        assert!(!crate::dispute::is_first_signature(&sk(0x21), &r, slot + 10, &n1).unwrap());

        // The price stays the one frozen in the Ark lock.
        let other_price = at_n("n1-price.json", ark_lock(61_000.0, ""));
        assert!(
            evaluate_and_sign_dispute_locked(&sk(0x21), &r, 0.0, 0, slot + 10, &other_price)
                .is_err()
        );

        // A lock stored before stage 1 was recorded: it may have been completed, so it holds.
        let mut legacy = ark_lock(60_000.0, "");
        legacy.ark_stage_one = false;
        let n1_legacy = at_n("n1-legacy.json", legacy);
        assert!(!crate::dispute::is_first_signature(&sk(0x21), &r, slot + 10, &n1_legacy).unwrap());
        assert!(
            evaluate_and_sign_dispute_locked(&sk(0x21), &r, 0.0, 0, slot + 10, &n1_legacy).is_err()
        );

        // Checkpoint released: the Ark payout can complete, so the lock holds.
        let n1_ck = at_n("n1-ck.json", ark_lock(60_000.0, &"12".repeat(64)));
        assert!(!crate::dispute::is_first_signature(&sk(0x21), &r, slot + 10, &n1_ck).unwrap());
        let err =
            evaluate_and_sign_dispute_locked(&sk(0x21), &r, 0.0, 0, slot + 10, &n1_ck).unwrap_err();
        assert!(
            format!("{err:#}").contains("already signed for dispute tx"),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Draft 5, P3: the gap of PR 35 closed. The user locks slot S at N1 (honest) and N3
    /// (malicious) only. The LP's request for S2 reaches N2, which does not see the records of S
    /// in time. With a `Cert_2(S)` N2 joins S, its lock on the later S2 gives way, and N2 can
    /// sign S, so the LP finishes S through its honest leaf [LP, N1, N2] (P4).
    #[test]
    fn cert2_lets_an_honest_nostracle_join_a_past_slot() {
        let dir = std::env::temp_dir().join(format!("nostracle-cert2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n2 = FileStorage::open(dir.join("n2.json")).unwrap();

        let opened = 1_795_000_000u64;
        let ends_at = opened + 86_400;
        let now_lock = ends_at - 3_000;
        let slot_s = ((now_lock / 600) + 1) * 600;
        let (user_req, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot_s);
        let rec_n1 = test_lock_record(&user_req, 0x21);
        let rec_n3 = test_lock_record(&user_req, 0x23);

        // After the end of the term the LP locks S2 at N2.
        let now_lp = ends_at;
        let slot_s2 = ((now_lp / 600) + 1) * 600;
        let (lp_req, _) = make_v6_exit_request("short", "USD", 0x44, opened, ends_at, slot_s2);
        evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp, None, &n2).unwrap();

        // One peer's lock is no `Cert_2`: S is in the past, so N2 refuses it.
        let mut join = user_req.clone();
        join.lock_records = vec![rec_n1.clone()];
        let err = evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2).unwrap_err();
        assert!(
            format!("{err:#}").contains("already locked to exit slot"),
            "{err:#}"
        );
        // A record of the LP's own request does not count for the user's slot.
        join.lock_records = vec![rec_n1.clone(), test_lock_record(&lp_req, 0x23)];
        assert!(evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2).is_err());

        // With N1's and N3's locks on S, N2 joins S and leaves S2.
        join.lock_records = vec![rec_n1.clone(), rec_n3.clone()];
        let lock = evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2).unwrap();
        assert_eq!(lock.target_slot_epoch, slot_s);
        assert_eq!(lock.requester_pubkey_hex, xhex(0x33));
        assert_eq!(
            n2.get_exit_lock(&user_req.vtxo_outpoint)
                .unwrap()
                .target_slot_epoch,
            slot_s
        );
        // A retry is the same lock; the LP's S2 cannot come back for the requester's 2 hours.
        assert_eq!(
            evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp + 60, None, &n2).unwrap(),
            lock
        );
        assert!(
            evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp + 60, None, &n2).is_err()
        );

        // A fresh Nostracle joins S with a `Cert_2` too, but never a slot after the next one.
        let n2b = FileStorage::open(dir.join("n2b.json")).unwrap();
        assert_eq!(
            evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2b)
                .unwrap()
                .target_slot_epoch,
            slot_s
        );
        let far = slot_s2 + 1_200;
        let (far_req, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, far);
        let mut far_join = far_req.clone();
        far_join.lock_records = vec![
            test_lock_record(&far_req, 0x21),
            test_lock_record(&far_req, 0x23),
        ];
        let n2c = FileStorage::open(dir.join("n2c.json")).unwrap();
        let err =
            evaluate_and_lock_exit_request(&sk(0x22), &far_join, now_lp, None, &n2c).unwrap_err();
        assert!(
            format!("{err:#}").contains("after the next slot"),
            "{err:#}"
        );

        // Same slot, other requester (Antigravity, PR 39): N2 locked S2 for the LP, N1 and N3
        // locked S2 for the user. Without a `Cert_2` the user's request gets the LP's lock as it
        // is; with one, N2's lock moves to the user, so N2 can sign the certified slot.
        let n2d = FileStorage::open(dir.join("n2d.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp, None, &n2d).unwrap();
        let (user_s2, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot_s2);
        let kept = evaluate_and_lock_exit_request(&sk(0x22), &user_s2, now_lp, None, &n2d).unwrap();
        assert_eq!(kept.requester_pubkey_hex, xhex(0x44));
        let mut user_s2_join = user_s2.clone();
        user_s2_join.lock_records = vec![
            test_lock_record(&user_s2, 0x21),
            test_lock_record(&user_s2, 0x23),
        ];
        let moved =
            evaluate_and_lock_exit_request(&sk(0x22), &user_s2_join, now_lp, None, &n2d).unwrap();
        assert_eq!(moved.target_slot_epoch, slot_s2);
        assert_eq!(moved.requester_pubkey_hex, xhex(0x33));
        // the LP's retry now gets the user's lock, never its own back
        assert_eq!(
            evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp + 60, None, &n2d).unwrap(),
            moved
        );

        assert!(moved.certified);

        // Part C (Antigravity's review of PR 41): a `Cert_2` join never replaces a committed
        // lock, for an earlier slot or for a lower requester on the same slot.
        let n2e = FileStorage::open(dir.join("n2e.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp, None, &n2e).unwrap();
        n2e.commit_slot(&lp_req.vtxo_outpoint, slot_s2, &xhex(0x44))
            .unwrap();
        assert!(evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2e).is_err());
        assert!(
            evaluate_and_lock_exit_request(&sk(0x22), &user_s2_join, now_lp, None, &n2e).is_err()
        );
        let kept = n2e.get_exit_lock(&lp_req.vtxo_outpoint).unwrap();
        assert_eq!(kept.target_slot_epoch, slot_s2);
        assert_eq!(kept.requester_pubkey_hex, xhex(0x44));
        assert!(!n2e.is_fenced(&lp_req.vtxo_outpoint, slot_s2));

        // But a slot committed for the user's payout (a peer's `sign-intent`) lets the LP's
        // lock on it join the user's `Cert_2`, so N2 can co-sign it (P4; the re-review of
        // PR 43). The slot stays, and the lock never moves to another requester again.
        let n2f = FileStorage::open(dir.join("n2f.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &lp_req, now_lp, None, &n2f).unwrap();
        n2f.commit_slot(&lp_req.vtxo_outpoint, slot_s2, &xhex(0x33))
            .unwrap();
        assert!(n2f
            .commit_slot(&lp_req.vtxo_outpoint, slot_s2, &xhex(0x44))
            .is_err());
        assert!(evaluate_and_lock_exit_request(&sk(0x22), &join, now_lp, None, &n2f).is_err());
        let joined =
            evaluate_and_lock_exit_request(&sk(0x22), &user_s2_join, now_lp, None, &n2f).unwrap();
        assert_eq!(joined.target_slot_epoch, slot_s2);
        assert_eq!(joined.requester_pubkey_hex, xhex(0x33));
        assert!(!n2f.is_fenced(&lp_req.vtxo_outpoint, slot_s2));
        let mut lp_back = lp_req.clone();
        lp_back.lock_records = vec![
            test_lock_record(&lp_req, 0x21),
            test_lock_record(&lp_req, 0x23),
        ];
        assert!(evaluate_and_lock_exit_request(&sk(0x22), &lp_back, now_lp, None, &n2f).is_err());
        assert_eq!(
            n2f.get_exit_lock(&lp_req.vtxo_outpoint)
                .unwrap()
                .requester_pubkey_hex,
            xhex(0x33)
        );

        // No flip-flop (Antigravity's re-review of PR 39): a malicious N3 that locked S2 for both
        // parties gives each a `Cert_2` with an honest peer. However the two are sent, in any
        // order and as often as anyone likes, N2 ends on the lower requester pubkey and stays.
        let mut lp_join = lp_req.clone();
        lp_join.lock_records = vec![
            test_lock_record(&lp_req, 0x21),
            test_lock_record(&lp_req, 0x23),
        ];
        let lowest = xhex(0x33).min(xhex(0x44));
        for round in 0..3 {
            let order = if round % 2 == 0 {
                [&lp_join, &user_s2_join]
            } else {
                [&user_s2_join, &lp_join]
            };
            for r in order {
                let _ =
                    evaluate_and_lock_exit_request(&sk(0x22), r, now_lp + 120 + round, None, &n2d);
            }
            let held = n2d.get_exit_lock(&lp_req.vtxo_outpoint).unwrap();
            assert_eq!(held.target_slot_epoch, slot_s2);
            assert_eq!(held.requester_pubkey_hex, lowest, "round {round}");
        }

        // An own lock on an earlier slot does not give way to a later one with a `Cert_2`: the
        // earliest slot wins, and moving it falls under P5.
        let n1 = FileStorage::open(dir.join("n1.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x21), &user_req, now_lock, None, &n1).unwrap();
        let (later, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot_s2);
        let mut later_join = later.clone();
        later_join.lock_records = vec![
            test_lock_record(&later, 0x22),
            test_lock_record(&later, 0x23),
        ];
        let err =
            evaluate_and_lock_exit_request(&sk(0x21), &later_join, now_lp, None, &n1).unwrap_err();
        assert!(
            format!("{err:#}").contains("already locked to exit slot"),
            "{err:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Draft 5, P5: the residual of PR 38 closed. The user locks S at N1 only (a malicious N3
    /// keeps its record back). Two hours after S the user moves N1 and N2 to S2: both fence S.
    /// When N3 later shows its record for S, no `Cert_2(S)` brings N1 or N2 back to S, and N1's
    /// old record for S no longer counts, because its later record for S2 shows that it moved.
    #[test]
    fn fence_stops_a_moved_slot_from_coming_back() {
        let dir = std::env::temp_dir().join(format!("nostracle-fence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n1 = FileStorage::open(dir.join("n1.json")).unwrap();
        let n2 = FileStorage::open(dir.join("n2.json")).unwrap();

        let opened = 1_795_000_000u64;
        let ends_at = opened + 30 * 86_400;
        let now_lock = opened + 3 * 86_400;
        let slot_s = ((now_lock / 600) + 1) * 600;
        let (req_s, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot_s);
        evaluate_and_lock_exit_request(&sk(0x21), &req_s, now_lock, None, &n1).unwrap();

        // Two hours after S, S counts one lock: the user moves N1 to S2, and N1 fences S.
        let later = slot_s + REQUESTER_REPLACE_AFTER_SECS;
        let slot_s2 = ((later / 600) + 1) * 600;
        let (req_s2, _) = make_v6_exit_request("short", "USD", 0x33, opened, ends_at, slot_s2);
        let sub_quorum = SlotState {
            prices: Some(3),
            locks: Some(1),
            signed: false,
            committed: false,
            by_round: None,
        };
        let moved = evaluate_and_lock_exit_request_with_peer_state(
            &sk(0x21),
            &req_s2,
            later,
            None,
            &n1,
            sub_quorum,
            &[],
        )
        .unwrap();
        assert_eq!(moved.target_slot_epoch, slot_s2);
        assert!(n1.is_fenced(&req_s.vtxo_outpoint, slot_s));
        assert!(!n1.is_fenced(&req_s.vtxo_outpoint, slot_s2));

        // N2 locks S2 too; N1's earlier lock on S gave way, so N2 fences S as well.
        evaluate_and_lock_exit_request_with_peer_state(
            &sk(0x22),
            &req_s2,
            later,
            None,
            &n2,
            SlotState::default(),
            &[PeerSlot {
                slot: slot_s,
                requester: xhex(0x33),
                state: sub_quorum,
            }],
        )
        .unwrap();
        assert!(n2.is_fenced(&req_s.vtxo_outpoint, slot_s));

        // N3 now shows its record for S. Even a full `Cert_2(S)` brings neither back to S.
        let mut join_s = req_s.clone();
        join_s.lock_records = vec![
            test_lock_record(&req_s, 0x21),
            test_lock_record(&req_s, 0x22),
            test_lock_record(&req_s, 0x23),
        ];
        for (k, st) in [(0x21, &n1), (0x22, &n2)] {
            let err =
                evaluate_and_lock_exit_request(&sk(k), &join_s, later + 60, None, st).unwrap_err();
            assert!(format!("{err:#}").contains("is fenced"), "{err:#}");
            assert_eq!(
                st.get_exit_lock(&req_s.vtxo_outpoint)
                    .unwrap()
                    .target_slot_epoch,
                slot_s2
            );
        }

        // Part C, 3.5: N1's old record for S still counts in a `Cert_2`, even next to its later
        // record for S2; only a fence retires a slot. A Nostracle that never saw the fence learns
        // of it from its peers directly (B0, B3), not from `locked_at`.
        let own = xhex(0x22);
        let view = manifest_view(&req_s);
        let old_and_new = vec![
            test_lock_record(&req_s, 0x21),
            test_lock_record(&req_s, 0x23),
            test_lock_record(&req_s2, 0x21),
        ];
        let peers = cert_peers(&view, slot_s, &xhex(0x33), &own, &old_and_new);
        assert_eq!(
            peers.into_iter().collect::<Vec<_>>(),
            vec![xhex(0x21), xhex(0x23)]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn committed_and_fenced_slots_exclude_each_other_and_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("nostracle-commit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("n1.json");
        let opened = 1_795_000_000u64;
        let slot = (opened + 3 * 86_400) / 600 * 600;
        let (req, _) =
            make_v6_exit_request("short", "USD", 0x33, opened, opened + 30 * 86_400, slot);
        let out = req.vtxo_outpoint.clone();
        {
            let st = FileStorage::open(&path).unwrap();
            st.commit_slot(&out, slot, "").unwrap();
            assert!(st.fence_slot(&out, slot).is_err());
            st.fence_slot(&out, slot + 600).unwrap();
            assert!(st.commit_slot(&out, slot + 600, "").is_err());
            let mut view = manifest_view(&req);
            view.lock_records = vec![test_lock_record(&req, 0x21)];
            st.keep_coin_record(&out, &view, "8882|1", "{\"kind\":8882}")
                .unwrap();
            // a record signed again under the same key does not grow the store
            st.keep_coin_record(&out, &view, "8882|1", "{\"kind\":8882,\"again\":1}")
                .unwrap();

            // `fence_and_lock` checks under the same lock as its write: never a lock on a
            // fenced slot, never a fence on or a move off a committed slot.
            let lock_on = |s: u64| ExitRequestLock {
                target_slot_epoch: s,
                ..evaluate_and_lock_exit_request(
                    &sk(0x21),
                    &req,
                    slot - 60,
                    None,
                    &FileStorage::open(dir.join(format!("tmp-{s}.json"))).unwrap(),
                )
                .unwrap()
            };
            let held = FileStorage::open(dir.join("held.json")).unwrap();
            held.fence_and_lock(&out, lock_on(slot), true, &[]).unwrap();
            held.commit_slot(&out, slot, "").unwrap();
            assert!(held
                .fence_and_lock(&out, lock_on(slot + 600), true, &[])
                .is_err());
            assert!(held
                .fence_and_lock(&out, lock_on(slot), true, &[slot])
                .is_err());
            // nor a switch to another requester on the committed slot
            let other = ExitRequestLock {
                requester_pubkey_hex: xhex(0x44),
                ..lock_on(slot)
            };
            assert!(held.fence_and_lock(&out, other, true, &[]).is_err());
            held.fence_slot(&out, slot + 1_200).unwrap();
            assert!(held
                .fence_and_lock(&out, lock_on(slot + 1_200), false, &[])
                .is_ok()); // not replacing: the existing lock is returned unchanged
            assert_eq!(held.get_exit_lock(&out).unwrap().target_slot_epoch, slot);
            let fresh = FileStorage::open(dir.join("fresh.json")).unwrap();
            fresh.fence_slot(&out, slot).unwrap();
            assert!(fresh
                .fence_and_lock(&out, lock_on(slot), false, &[])
                .is_err());
            assert!(fresh.get_exit_lock(&out).is_none());
        }
        let st = FileStorage::open(&path).unwrap();
        assert!(st.is_committed(&out, slot));
        assert!(!st.is_committed(&out, slot + 600));
        assert!(st.is_fenced(&out, slot + 600));
        let coin = st.coin_records(&out.to_uppercase()).unwrap();
        assert_eq!(coin.records.len(), 1);
        assert_eq!(
            st.coin_record(&out, "8882|1").as_deref(),
            Some("{\"kind\":8882}")
        );
        assert!(coin.manifest.lock_records.is_empty());
        assert_eq!(coin.manifest.vtxo_outpoint, req.vtxo_outpoint);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_intent_answers_and_the_senders_decision() {
        use crate::intent::{
            answer_intent, check_intent, decide, IntentAnswer, IntentStatus, Outcome, SignIntent,
        };
        let dir = tempfile::tempdir().unwrap();
        let opened = 1_795_000_200u64;
        let ends_at = opened + 86_400;
        let slot = opened + 43_200;
        let (exit_req, _) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        let p1 = make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await;
        let p2 = make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await;
        let p3 = make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await;
        let mut manifest = manifest_view(&exit_req);
        manifest.lock_records = vec![
            test_lock_record(&exit_req, 0x21),
            test_lock_record(&exit_req, 0x23),
        ];
        manifest.slot_attestations = vec![p1.clone(), p2, p3];
        let intent = SignIntent {
            manifest: manifest.clone(),
            slot,
            requester: xhex(0x33),
            created_at: slot + 120,
        };
        let (n1, n2) = (xhex(0x21), xhex(0x22));

        // The sender's own record, a `Cert_2` and priced attestations.
        check_intent(&intent, &n1, &n2).unwrap();
        assert!(check_intent(&intent, &n2, &n2).is_err()); // from itself
        assert!(check_intent(&intent, &xhex(0x24), &n2).is_err()); // not in the quorum
        let mut no_own = intent.clone();
        no_own.manifest.lock_records = vec![test_lock_record(&exit_req, 0x23)];
        assert!(check_intent(&no_own, &n1, &n2).is_err());
        let mut no_cert = intent.clone();
        no_cert.manifest.lock_records = vec![test_lock_record(&exit_req, 0x21)];
        assert!(check_intent(&no_cert, &n1, &n2).is_err());
        let mut one_price = intent.clone();
        one_price.manifest.slot_attestations = vec![p1];
        assert!(check_intent(&one_price, &n1, &n2).is_err());
        let mut stranger = intent.clone();
        stranger.requester = xhex(0x55);
        assert!(check_intent(&stranger, &n1, &n2).is_err());

        // A coin the receiver never locked: `invalid`, and nothing is written. So a caller with
        // keys of its own cannot make up a quorum (the review of PR 43).
        let unknown = FileStorage::open(dir.path().join("unknown.json")).unwrap();
        let u = answer_intent(&unknown, &Default::default(), &intent, &n1, &n2);
        assert_eq!(u.status, IntentStatus::Invalid, "{}", u.reason);
        assert!(!unknown.is_committed(&exit_req.vtxo_outpoint, slot));
        assert!(unknown.coin_records(&exit_req.vtxo_outpoint).is_none());

        // `ok`: the receiver, which locked the slot too, commits it and never fences it.
        let fresh = FileStorage::open(dir.path().join("fresh.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &exit_req, slot - 60, None, &fresh).unwrap();
        // the same coin under other terms (another quorum) is refused
        let (other_terms, _) =
            make_v6_exit_request("short", "EUR", 0x33, opened, ends_at + 600, slot);
        let mut forged = intent.clone();
        forged.manifest = manifest_view(&other_terms);
        forged.manifest.lock_records = manifest.lock_records.clone();
        forged.manifest.slot_attestations = manifest.slot_attestations.clone();
        assert_eq!(
            answer_intent(&fresh, &Default::default(), &forged, &n1, &n2).reason,
            "another contract than the one locked here"
        );
        assert!(!fresh.is_committed(&exit_req.vtxo_outpoint, slot));
        let ok = answer_intent(&fresh, &Default::default(), &intent, &n1, &n2);
        assert_eq!(ok.status, IntentStatus::Ok, "{}", ok.reason);
        assert!(ok.answers(&intent));
        assert!(fresh.is_committed(&exit_req.vtxo_outpoint, slot));
        assert!(fresh.fence_slot(&exit_req.vtxo_outpoint, slot).is_err());
        let mut later = intent.clone();
        later.created_at += 1;
        assert!(!ok.answers(&later));
        assert_eq!(
            answer_intent(&fresh, &Default::default(), &no_cert, &n1, &n2).status,
            IntentStatus::Invalid
        );

        // `fenced`
        let fenced = FileStorage::open(dir.path().join("fenced.json")).unwrap();
        fenced
            .keep_coin_record(
                &exit_req.vtxo_outpoint,
                &manifest_view(&exit_req),
                &format!("8882|{}|{}", slot - 600, xhex(0x33)),
                &test_lock_record(&exit_req, 0x22),
            )
            .unwrap();
        fenced.fence_slot(&exit_req.vtxo_outpoint, slot).unwrap();
        let f = answer_intent(&fenced, &Default::default(), &intent, &n1, &n2);
        assert_eq!(f.status, IntentStatus::Fenced);
        assert!(!fenced.is_committed(&exit_req.vtxo_outpoint, slot));

        // `earlier`: the receiver holds slot - 600, with its record
        let earlier_slot = slot - 600;
        let (earlier_req, _) =
            make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, earlier_slot);
        let holder = FileStorage::open(dir.path().join("holder.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &earlier_req, earlier_slot - 60, None, &holder)
            .unwrap();
        let record = test_lock_record(&earlier_req, 0x22);
        holder
            .keep_coin_record(
                &earlier_req.vtxo_outpoint,
                &manifest_view(&earlier_req),
                &format!("8882|{earlier_slot}|{}", xhex(0x33)),
                &record,
            )
            .unwrap();
        let e = answer_intent(&holder, &Default::default(), &intent, &n1, &n2);
        assert_eq!(e.status, IntentStatus::Earlier, "{}", e.reason);
        assert_eq!(e.lock_records, vec![record.clone()]);
        assert!(!holder.is_committed(&exit_req.vtxo_outpoint, slot));

        // The sender's decision.
        let sender = FileStorage::open(dir.path().join("sender.json")).unwrap();
        assert_eq!(
            decide(&intent, &[(n2.clone(), ok.clone())], &[], &sender),
            Outcome::Sign
        );
        assert_eq!(
            decide(&intent, &[(n2.clone(), e.clone())], &[], &sender),
            Outcome::Earlier {
                slot: earlier_slot,
                requester: xhex(0x33),
                records: vec![]
            }
        );
        // an `earlier` that its own record does not back is ignored
        let mut unbacked = e.clone();
        unbacked.lock_records = vec![test_lock_record(&earlier_req, 0x23)];
        assert_eq!(
            decide(&intent, &[(n2.clone(), unbacked)], &[], &sender),
            Outcome::Sign
        );
        // nor one for a slot the sender fenced
        let sender_fenced = FileStorage::open(dir.path().join("sender-fenced.json")).unwrap();
        sender_fenced
            .fence_slot(&exit_req.vtxo_outpoint, earlier_slot)
            .unwrap();
        assert_eq!(
            decide(&intent, &[(n2.clone(), e)], &[], &sender_fenced),
            Outcome::Sign
        );
        // nor one for a slot before the contract opened
        let (before_req, _) =
            make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, opened - 600);
        let mut before = IntentAnswer::to_test(&intent, IntentStatus::Earlier);
        before.lock_records = vec![test_lock_record(&before_req, 0x22)];
        assert_eq!(
            decide(&intent, &[(n2.clone(), before)], &[], &sender),
            Outcome::Sign
        );
        // a fence without the words of two Nostracles does not stop the signature
        let other = xhex(0x23);
        assert_eq!(
            decide(
                &intent,
                &[(n2.clone(), ok.clone()), (other.clone(), f.clone())],
                &[],
                &sender
            ),
            Outcome::Sign
        );
        // one that a round decided, with both words, does
        let key = crate::rounds::key_of(&intent.manifest, slot, crate::round::Reason::SubQuorum);
        let fence = crate::round::RoundOutcome::Fence;
        let word = |n: u8| crate::round::sign_outcome(&sk(n), &key, &fence, slot + 1_000).unwrap();
        let mut proven = f;
        for (words, stops) in [
            (vec![word(0x23)], false),
            (vec![word(0x23), word(0x22)], true),
        ] {
            proven.rounds = vec![crate::storage::StoredRound {
                key: key.clone(),
                outcome: fence.clone(),
                proof: words,
            }];
            let answers = [(n2.clone(), ok.clone()), (other.clone(), proven.clone())];
            let o = decide(&intent, &answers, &[], &sender);
            assert_eq!(matches!(o, Outcome::Fenced { .. }), stops, "{o:?}");
        }

        // Over HTTP: a signed `sign-intent` gets a signed answer bound to it.
        let served = FileStorage::open(dir.path().join("served.json")).unwrap();
        evaluate_and_lock_exit_request(&sk(0x22), &exit_req, slot - 60, None, &served).unwrap();
        let state = crate::peer_api::ApiState::new(served.clone(), sk(0x22));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, crate::peer_api::router(state)).await });
        let http = reqwest::Client::new();
        let now = crate::oracle::now();
        let mut live = intent.clone();
        live.created_at = now;
        let env = crate::peer_api::Envelope::sign(
            &sk(0x21),
            "sign-intent",
            crate::intent::SIGN_INTENT_PATH,
            &live,
            now,
        )
        .unwrap();
        let answer = crate::intent::post_intent(&http, &url, &env, &n2)
            .await
            .unwrap();
        assert_eq!(answer.status, IntentStatus::Ok, "{}", answer.reason);
        assert!(answer.answers(&live));
        assert!(served.is_committed(&exit_req.vtxo_outpoint, slot));
        // an answer is only taken from the peer it was asked of
        assert!(crate::intent::post_intent(&http, &url, &env, &xhex(0x23))
            .await
            .is_err());
        // the intent's time must be the envelope's
        let mut skewed = live.clone();
        skewed.created_at -= 1;
        let bad = crate::peer_api::Envelope::sign(
            &sk(0x21),
            "sign-intent",
            crate::intent::SIGN_INTENT_PATH,
            &skewed,
            now,
        )
        .unwrap();
        assert!(crate::intent::post_intent(&http, &url, &bad, &n2)
            .await
            .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_lower_requester_on_the_same_slot_counts_with_a_cert2_only() {
        use crate::intent::{answer_intent, decide, IntentStatus, Outcome, SignIntent};
        let dir = tempfile::tempdir().unwrap();
        let opened = 1_795_000_200u64;
        // after the term both parties may ask for the exit
        let ends_at = opened + 42_600;
        let slot = opened + 43_200;
        let (a, _) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        let (b, _) = make_v6_exit_request("short", "EUR", 0x44, opened, ends_at, slot);
        let (lo, hi) = if xhex(0x33) < xhex(0x44) {
            (a, b)
        } else {
            (b, a)
        };
        let lo_key = lo.requester_pubkey_hex.trim().to_lowercase();
        let hi_key = hi.requester_pubkey_hex.trim().to_lowercase();
        let mut manifest = manifest_view(&hi);
        manifest.lock_records = vec![test_lock_record(&hi, 0x21), test_lock_record(&hi, 0x23)];
        manifest.slot_attestations = vec![
            make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await,
            make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await,
            make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await,
        ];
        let intent = SignIntent {
            manifest,
            slot,
            requester: hi_key.clone(),
            created_at: slot + 120,
        };
        let (n1, n2) = (xhex(0x21), xhex(0x22));

        // N2 holds (slot, lo), with its own record.
        let holder = || {
            let path = dir.path().join(format!("{}.json", rand_name()));
            let st = FileStorage::open(path).unwrap();
            evaluate_and_lock_exit_request(&sk(0x22), &lo, slot - 60, None, &st).unwrap();
            st.keep_coin_record(
                &lo.vtxo_outpoint,
                &manifest_view(&lo),
                &format!("8882|{slot}|{lo_key}"),
                &test_lock_record(&lo, 0x22),
            )
            .unwrap();
            st
        };

        // Alone, its lock gives way: it commits the slot for the higher requester's payout.
        let alone = holder();
        let ok = answer_intent(&alone, &Default::default(), &intent, &n1, &n2);
        assert_eq!(ok.status, IntentStatus::Ok, "{}", ok.reason);
        // committed for the higher requester: N2 may join that lock, never another
        assert_eq!(
            alone.committed_requester(&lo.vtxo_outpoint, slot),
            Some(hi_key.clone())
        );
        let mut for_lo = intent.clone();
        for_lo.requester = lo_key.clone();
        for_lo.manifest.lock_records =
            vec![test_lock_record(&lo, 0x21), test_lock_record(&lo, 0x23)];
        // a later intent for the other requester on that slot is stopped, with the evidence
        let c = answer_intent(&alone, &Default::default(), &for_lo, &n1, &n2);
        assert_eq!(c.status, IntentStatus::Conflict);
        let sender = FileStorage::open(dir.path().join("asks-lo.json")).unwrap();
        let o = decide(&for_lo, &[(n2.clone(), c.clone())], &[], &sender);
        assert!(
            matches!(&o, Outcome::Conflict(k) if k.slot == slot && k.requester == hi_key),
            "{o:?}"
        );
        // a claimed commitment without its `Cert_2` is ignored
        let mut bare = c;
        bare.conflict
            .as_mut()
            .unwrap()
            .evidence
            .lock_records
            .clear();
        let o = decide(&for_lo, &[(n2.clone(), bare)], &[], &sender);
        assert_eq!(o, Outcome::Sign);

        // With N3's record for (slot, lo) as well, it has a `Cert_2`: `earlier`, and the sender
        // reaches the same verdict from the answer and the records it knows.
        let mut with_n3 = intent.clone();
        with_n3
            .manifest
            .lock_records
            .push(test_lock_record(&lo, 0x23));
        let st = holder();
        let e = answer_intent(&st, &Default::default(), &with_n3, &n1, &n2);
        assert_eq!(e.status, IntentStatus::Earlier, "{}", e.reason);
        assert!(!st.is_committed(&lo.vtxo_outpoint, slot));
        let sender = FileStorage::open(dir.path().join("sender.json")).unwrap();
        // and it carries the `Cert_2`, to start a round with
        let lower = |o: Outcome| match o {
            Outcome::Earlier {
                slot: s,
                requester,
                records,
            } => {
                assert_eq!((s, &requester), (slot, &lo_key));
                let n = cert_peers(&with_n3.manifest, slot, &lo_key, "", &records).len();
                assert_eq!(n, 2);
            }
            o => panic!("{o:?}"),
        };
        lower(decide(&with_n3, &[(n2.clone(), e.clone())], &[], &sender));
        // the record may also come from a peer's coin view (B0) rather than the intent
        lower(decide(
            &intent,
            &[(n2.clone(), e.clone())],
            &[test_lock_record(&lo, 0x23)],
            &sender,
        ));
        // without N3's record, the answerer's alone is no `Cert_2`
        assert_eq!(decide(&intent, &[(n2, e)], &[], &sender), Outcome::Sign);
    }

    /// Two `sign-intent`s that cross: N1 holds (slot, lo) and N2 (slot, hi), both with N3's
    /// record. Each commits the slot for the other's requester and answers `ok`, so both senders
    /// decide to sign. Neither may: that would be two payouts.
    #[tokio::test]
    async fn crossed_sign_intents_never_sign_two_requesters() {
        use crate::intent::{
            answer_intent, decide, settle_outcome, IntentStatus, Outcome, SignIntent,
        };
        let dir = tempfile::tempdir().unwrap();
        let opened = 1_795_000_200u64;
        let ends_at = opened + 42_600;
        let slot = opened + 43_200;
        let (a, _) = make_v6_exit_request("short", "EUR", 0x33, opened, ends_at, slot);
        let (b, _) = make_v6_exit_request("short", "EUR", 0x44, opened, ends_at, slot);
        let (lo, hi) = if xhex(0x33) < xhex(0x44) {
            (a, b)
        } else {
            (b, a)
        };
        let proofs = vec![
            make_slot_proof(0x21, Fiat::Eur, slot, 60_000).await,
            make_slot_proof(0x22, Fiat::Eur, slot, 60_100).await,
            make_slot_proof(0x23, Fiat::Eur, slot, 59_900).await,
        ];
        let side = |req: &ExitRequest, own: u8| {
            let st = FileStorage::open(dir.path().join(format!("{}.json", rand_name()))).unwrap();
            evaluate_and_lock_exit_request(&sk(own), req, slot - 60, None, &st).unwrap();
            let requester = req.requester_pubkey_hex.trim().to_lowercase();
            st.keep_coin_record(
                &req.vtxo_outpoint,
                &manifest_view(req),
                &format!("8882|{slot}|{requester}"),
                &test_lock_record(req, own),
            )
            .unwrap();
            let mut manifest = manifest_view(req);
            manifest.lock_records = vec![test_lock_record(req, own), test_lock_record(req, 0x23)];
            manifest.slot_attestations = proofs.clone();
            let intent = SignIntent {
                manifest,
                slot,
                requester,
                created_at: slot + 120,
            };
            (st, intent)
        };
        let (st1, i1) = side(&lo, 0x21);
        let (st2, i2) = side(&hi, 0x22);
        let (n1, n2) = (xhex(0x21), xhex(0x22));
        let from_n2 = answer_intent(&st2, &Default::default(), &i1, &n1, &n2);
        let from_n1 = answer_intent(&st1, &Default::default(), &i2, &n2, &n1);
        assert_eq!(from_n2.status, IntentStatus::Ok, "{}", from_n2.reason);
        assert_eq!(from_n1.status, IntentStatus::Ok, "{}", from_n1.reason);
        let d1 = decide(&i1, &[(n2, from_n2)], &[], &st1);
        let d2 = decide(&i2, &[(n1, from_n1)], &[], &st2);
        assert_eq!((&d1, &d2), (&Outcome::Sign, &Outcome::Sign));
        assert_eq!(settle_outcome(&st1, &i1, d1), None);
        assert_eq!(settle_outcome(&st2, &i2, d2), None);

        // Not crossed: N1 committed its own slot first, and N2's intent is then stopped.
        let (st1, i1) = side(&lo, 0x21);
        assert_eq!(
            settle_outcome(&st1, &i1, Outcome::Sign),
            Some(Outcome::Sign)
        );
        assert_eq!(
            answer_intent(&st1, &Default::default(), &i2, &xhex(0x22), &xhex(0x21)).status,
            IntentStatus::Conflict
        );
    }

    fn rand_name() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        format!("s{}", N.fetch_add(1, Ordering::Relaxed))
    }
}
