//! On-Demand BIP-342 Dispute signing for long-term Arkade DLC contracts (Leaf 2).
//!
//! When a counterparty goes offline mid-term (e.g. day 5 of a 30-day contract) or BTC drops
//! >= 50% (early liquidation), a user or Watchtower submits a `DisputeRequest` containing:
//! - A **2-party signed Contract Manifest** (`user_manifest_sig_hex` + `lp_manifest_sig_hex`)
//!   binding the immutable contract terms (`vtxo_outpoint`, `notional`, `funding_bps`, `opened_at`,
//!   `user_payout_script`, `lp_payout_script`, `vtxo_pk_script`, `dispute_script`) to both
//!   `user_pubkey` and `lp_pubkey` via BIP-340 Schnorr signatures.
//! - The full unsigned Bitcoin payout transaction (`raw_tx_hex`).
//!
//! Each oracle in the `k-of-n` quorum independently:
//! 1. Verifies the dispute fee (`fee_paid_sats >= min_fee_sats`), that `dispute_timestamp` is about
//!    now (it sets the accrued funding) and that the watchtower bounty is within `max_bounty_sats`,
//! 2. Verifies BOTH BIP-340 Schnorr signatures (`user_manifest_sig` & `lp_manifest_sig`) over
//!    the canonical tagged hash `SHA256(tag||tag||canonical_manifest)`, preventing address spoofing
//!    or terms forgery by either party or a Watchtower,
//! 3. Deserializes `raw_tx_hex` and verifies input outpoint + exact payout scriptPubKeys,
//! 4. Verifies payout amounts fall within the ±1% volatility band around the oracle's own live
//!    aggregated spot price with exact collateral conservation,
//! 5. Independently computes the BIP-341/BIP-342 Tapscript sighash (`SIGHASH_DEFAULT`, leaf 0xc0)
//!    and signs ONLY that computed sighash with its BIP-340 Schnorr key.
//!
//! ## Manifest versions
//! - **v1** (`p2pfiat/dispute-manifest/v1`) commits to one `dispute_script_hex`: only that leaf
//!   can be disputed.
//! - **v2** (`p2pfiat/dispute-manifest/v2`) commits to the sorted BIP-341 leaf hashes of every
//!   k-of-n subset leaf (`dispute_leaf_hashes_hex`). The request's `dispute_script_hex` names the
//!   leaf being spent; it must be one of the committed leaves and contain this oracle's key.
//!   Any k online oracles can then settle a dispute, not only the first k.
//! - **v3** (`p2pfiat/dispute-manifest/v3`) is v2 plus `ends_at`, the end of the term. Funding
//!   accrues until then. Before it, only the user may force an exit: the request must carry the
//!   user's `user_exit_sig_hex`. After it, either party (or a watchtower) may.
//!
//! - **v4** (`p2pfiat/dispute-manifest/v4`) is v3 for contracts whose dispute leaves hold the key of a
//!   party next to the oracles' (`<csv> CSV DROP <party> CHECKSIGVERIFY <O_1> ... CHECKSIG`), so the
//!   oracles alone cannot spend the coin. The request carries that party's signature on exactly this
//!   transaction and leaf: `party_sig_hex`. The user's at any time, the LP's from `ends_at` on.
//!   There is no bounty output.
//!
//! - **v5** (`p2pfiat/dispute-manifest/v5`) is v4 plus offchain dispute leaves, settled inside Arkade
//!   (`dispute_mode: "ark"`, see `crate::offchain`). The manifest also commits to both parties' Ark
//!   payout scripts and the Arkade server key. Its onchain leaves are signed as in v4.
//!
//! - **v8** (`p2pfiat/dispute-manifest/v8`) is v7 plus a watchtower bounty: its amount, its output
//!   script and the script of the watchtower's fee wallet. An onchain dispute must pay the bounty
//!   in `output[2]` when that wallet paid the fee of the transaction that put the coin onchain
//!   (see `crate::chain`), and may not pay it otherwise. Both parties bear half.
//!
//! The single-sign lock binds the unsigned dispute **transaction** (txid) per `vtxo_outpoint`:
//! once a tx is approved, the oracle signs it for any committed leaf, and refuses every other tx.

use anyhow::{bail, ensure, Context, Result};
use kormir::bitcoin::consensus::deserialize;
use kormir::bitcoin::hashes::{sha256, Hash};
use kormir::bitcoin::script::Instruction;
use kormir::bitcoin::secp256k1::schnorr::Signature as SchnorrSig;
use kormir::bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use kormir::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use kormir::bitcoin::taproot::{LeafVersion, TapLeafHash};
use kormir::bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

const DUST_SATS: u64 = 350;
pub(crate) const PAYOUT_TOLERANCE_SATS: u64 = 1;
/// Maximum allowed L1 miner fee (5,000 sats) deducted from the contract pool for a Leaf 2
/// dispute transaction so it passes Bitcoin L1 mempool relay without enabling fee-burn griefing.
const MAX_MINER_FEE_SATS: u64 = 5_000;
/// Maximum allowed spot price drift (±1%) between the client's tx build time and each
/// oracle's live tick so a k-of-n quorum can still converge on one tx during volatile crashes
/// while rejecting any meaningful theft attempt.
pub(crate) const MAX_SPOT_DRIFT_RATIO: f64 = 0.01;
/// A dispute may be dated at most this far ahead of the oracle's clock (clock skew). The date sets
/// how much funding has accrued, so a future date would move collateral to one side.
const MAX_FUTURE_SECS: u64 = 300;
/// ...and at most this far back. Clients keep the date of their first attempt when they retry.
const MAX_AGE_SECS: u64 = 86_400;
/// A watchtower bounty of 1% of the pool may always be paid, and at least this much.
const MIN_BOUNTY_CAP_SATS: u64 = 1_000;
/// Exit design draft 6, D9: the bounty has a floor at what bringing the coin onchain costs at
/// 20 sat/vB, three steps and the refund package included (29,700 sats in `bountyForCollateral` of
/// p2pFiat). A bounty up to this much is allowed...
const MAX_FLOOR_BOUNTY_SATS: u64 = 30_000;
/// ...but never more than this share of the pool (5%, a tenth of a position at 100% collateral).
/// Smaller contracts get no offline promise and no bounty.
const MAX_FLOOR_BOUNTY_POOL_DIVISOR: u64 = 20;
const MANIFEST_TAG: &[u8] = b"p2pfiat/dispute-manifest/v1";
const MANIFEST_TAG_V2: &[u8] = b"p2pfiat/dispute-manifest/v2";
const MANIFEST_TAG_V3: &[u8] = b"p2pfiat/dispute-manifest/v3";
const MANIFEST_TAG_V4: &[u8] = b"p2pfiat/dispute-manifest/v4";
const MANIFEST_TAG_V5: &[u8] = b"p2pfiat/dispute-manifest/v5";
const MANIFEST_TAG_V6: &[u8] = b"p2pfiat/dispute-manifest/v6";
const MANIFEST_TAG_V7: &[u8] = b"p2pfiat/dispute-manifest/v7";
const MANIFEST_TAG_V8: &[u8] = b"p2pfiat/dispute-manifest/v8";
const MANIFEST_TAG_V9: &[u8] = b"p2pfiat/dispute-manifest/v9";
/// Times an absolute time lock can hold: from there on a number is a time, not a block height, and
/// a script number has 4 bytes.
const MIN_CLTV_TIME: u64 = 500_000_000;
const MAX_CLTV_TIME: u64 = 0x7fff_ffff;
/// BIP-68: the delay counts in units of 512 s.
const SEQUENCE_TYPE_FLAG: u32 = 1 << 22;
/// The user's consent to a forced exit before `ends_at`, over the manifest hash.
const EXIT_CONSENT_TAG: &[u8] = b"p2pfiat/exit-consent/v1";
/// Upper bound on committed dispute leaves (C(10,5) = 252), so a request cannot make the
/// oracle hash an unbounded list.
const MAX_DISPUTE_LEAVES: usize = 256;
pub const MAX_OPENING_FEE_BPS: u16 = 200;
pub const MAX_EXIT_RESERVE_BPS: u16 = 500;
pub const MIN_ORACLE_FEE_SATS: u64 = 350;
pub const MAX_ORACLE_FEE_SATS: u64 = 2_000;
pub const DEFAULT_WIPEOUT_THRESHOLD_BPS: u16 = 1_000;
pub const MAX_WIPEOUT_THRESHOLD_BPS: u16 = 2_500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OraclePayoutScript {
    pub pubkey_hex: String,
    pub l1_script_hex: String,
    pub ark_script_hex: String,
}

/// The largest bounty a dispute of a pool this size may pay: 1% of the pool (at least 1,000 sats,
/// with no upper cap since D9), or the floor of D9 where the pool can carry it.
pub fn max_bounty_sats(total_collateral_sats: u64) -> u64 {
    let one_percent = (total_collateral_sats / 100).max(MIN_BOUNTY_CAP_SATS);
    let floor = MAX_FLOOR_BOUNTY_SATS.min(total_collateral_sats / MAX_FLOOR_BOUNTY_POOL_DIVISOR);
    one_percent.max(floor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeRequest {
    pub contract_id: String,
    /// Spent DLC VTXO outpoint (`<txid>:<vout>`).
    pub vtxo_outpoint: String,
    pub currency: String,
    /// `"short"` (Stable USD/EUR) or `"long"` (2x Long BTC).
    #[serde(default = "default_side")]
    pub side: String,
    pub total_collateral_sats: u64,
    pub notional_fiat: f64,
    pub opened_at: u64,
    pub dispute_timestamp: u64,
    pub funding_rate_bps_per_day: f64,
    pub bounty_sats: u64,
    /// Optional Bitcoin L1 miner fee (0..=5000 sats) left as `inputs - outputs` for mempool relay.
    #[serde(default)]
    pub miner_fee_sats: u64,
    pub fee_paid_sats: u64,
    /// User x-only secp256k1 public key (64 hex chars).
    pub user_pubkey_hex: String,
    /// LP x-only secp256k1 public key (64 hex chars).
    pub lp_pubkey_hex: String,
    /// User BIP-340 Schnorr signature (128 hex chars) over the canonical Contract Manifest hash.
    pub user_manifest_sig_hex: String,
    /// LP BIP-340 Schnorr signature (128 hex chars) over the canonical Contract Manifest hash.
    pub lp_manifest_sig_hex: String,
    /// Full unsigned consensus-serialized Bitcoin payout transaction (hex).
    pub raw_tx_hex: String,
    /// Spent DLC VTXO P2TR `scriptPubKey` (hex).
    pub vtxo_pk_script_hex: String,
    /// The dispute leaf being spent. Since p2pFiat 06f8e70 this is an arkd `CSVMultisigTapscript`
    /// subset leaf (`<csv> OP_CSV OP_DROP <O_1> OP_CHECKSIGVERIFY ... <O_k> OP_CHECKSIG`); older
    /// contracts use one `OP_CHECKSIGADD` leaf. In a v1 manifest this exact script is committed;
    /// in a v2 manifest its leaf hash must be in `dispute_leaf_hashes_hex`.
    pub dispute_script_hex: String,
    /// Contract-bound User payout `scriptPubKey` (hex).
    pub user_payout_script_hex: String,
    /// Contract-bound LP payout `scriptPubKey` (hex).
    pub lp_payout_script_hex: String,
    /// Optional client-computed 32-byte BIP-342 sighash (64 hex chars); if present, must
    /// match the oracle's independently computed sighash byte-for-byte.
    #[serde(default)]
    pub sighash_hex: Option<String>,
    /// Contract Manifest version: `1` (default, commits to `dispute_script_hex`), `2` (commits to
    /// `dispute_leaf_hashes_hex`), `3` (v2 plus `ends_at`) or `4` (v3, with a party key per leaf).
    #[serde(default = "default_manifest_version")]
    pub manifest_version: u8,
    /// v2 and v3: BIP-341 leaf hashes (64 hex chars each, leaf version 0xc0) of every committed
    /// dispute leaf. Order does not matter; the manifest hash sorts them.
    #[serde(default)]
    pub dispute_leaf_hashes_hex: Vec<String>,
    /// v3 and v4: unix time at which the term ends.
    #[serde(default)]
    pub ends_at: u64,
    /// v3, before `ends_at`: the user's BIP-340 signature over
    /// `tagged_hash("p2pfiat/exit-consent/v1", manifest_hash)`.
    #[serde(default)]
    pub user_exit_sig_hex: Option<String>,
    /// v4: the BIP-340 signature, by the party whose key is in the leaf, on the BIP-342 sighash of
    /// this transaction and leaf. It is the party's part of the witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party_sig_hex: Option<String>,
    /// v5: the user's Ark payout script, committed by the manifest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_ark_script_hex: String,
    /// v5: the LP's Ark payout script, committed by the manifest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lp_ark_script_hex: String,
    /// v5: the Arkade server key in the offchain dispute leaves, committed by the manifest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ark_server_pubkey_hex: String,
    /// `"ark"` for a dispute settled inside Arkade (v5 offchain leaf); empty for onchain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dispute_mode: String,
    /// Ark mode: the unsigned checkpoint transaction; `raw_tx_hex` is then the Ark transaction.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_ck_tx_hex: String,
    /// Ark mode: Arkade's checkpoint leaf (`<delay> CSV DROP <server> CHECKSIG`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checkpoint_tapscript_hex: String,
    /// Ark mode: the party's signatures on the Ark transaction and on the checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party_ark_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party_ck_sig_hex: Option<String>,
    /// Ark mode: optional client-computed sighashes, compared with the oracle's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark_sighash_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ck_sighash_hex: Option<String>,
    /// Ark mode: two-phase signing stage — `""` or `"ark"` returns only `ark_signature_hex`
    /// (withholding `ck_signature_hex`); `"checkpoint"` requires a server-signed `final_ark_tx_b64`
    /// PSBT before releasing `ck_signature_hex`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ark_stage: String,
    /// Ark mode (`ark_stage: "checkpoint"`): base64 PSBT of the server-signed `finalArkTx`
    /// verified by the oracle and published in `kind: 8881` before releasing `ck_signature_hex`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub final_ark_tx_b64: String,
    /// v6 Blind Oracles: slot duration in seconds (e.g. 600).
    #[serde(default)]
    pub slot_interval_secs: u64,
    /// v6 Blind Oracles: quorum threshold k.
    #[serde(default)]
    pub oracle_quorum_threshold: u8,
    /// v6 Blind Oracles: all committed oracle x-only pubkeys (64 hex each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oracle_pubkeys_hex: Vec<String>,
    /// v6 Blind Oracles: Phase-2 locked slot epoch (`dispute_timestamp` must equal this).
    #[serde(default)]
    pub target_slot_epoch: u64,
    /// v6 Blind Oracles: Phase-2 signed `kind: 88` + `kind: 89` slot attestation proofs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slot_attestations: Vec<crate::blind::SlotAttestationProof>,
    /// v6 Blind Oracles: optional early forced-exit fee (0..=100 bps of notional) before `ends_at`.
    #[serde(default)]
    pub early_exit_fee_bps: u16,
    /// v7 Measure #3: maker-set opening fee (0..=200 bps of notional), vests over the term.
    #[serde(default)]
    pub opening_fee_bps: u16,
    /// v7 Measure #3: which role paid the opening fee (`"user"` or `"lp"`).
    #[serde(default = "default_fee_payer_role")]
    pub fee_payer_role: String,
    /// v7 Measure #8: symmetric per-party exit reserve locked inside `total_collateral_sats`.
    #[serde(default)]
    pub exit_reserve_sats: u64,
    /// v7 Measure #2: fixed fee per signing oracle included inside the settlement payout tx.
    #[serde(default)]
    pub oracle_fee_sats: u64,
    /// v7 Measure #2: committed L1 & Ark payout scripts per oracle pubkey.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oracle_payout_scripts: Vec<OraclePayoutScript>,
    /// v7 Measure #3/#8: equity threshold (bps of base pool) below which counterparty exit is exempt (E7).
    #[serde(default = "default_wipeout_threshold_bps")]
    pub wipeout_threshold_bps: u16,
    /// v8: the bounty of the watchtower when it put the coin onchain (0: none is agreed).
    #[serde(default)]
    pub watchtower_bounty_sats: u64,
    /// v8: the output script the bounty is paid to.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub watchtower_bounty_script_hex: String,
    /// v8: the script of the wallet the watchtower pays its onchain fees from.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub watchtower_fee_script_hex: String,
    /// v8: from when (unix seconds) the watchtower may put the coin onchain for that bounty: shortly
    /// before the coin's batch expires on Arkade. A coin in an earlier block pays none.
    #[serde(default)]
    pub watchtower_start_at: u64,
    /// v9: how long the long side's onchain leaves wait (seconds, BIP-68 steps of 512 s): the rest
    /// of the term when the coin was made. Offchain, its leaves open at `ends_at`.
    #[serde(default)]
    pub long_exit_delay_secs: u64,
    /// Optional non-manifest flag indicating Ark expiry grace for direct evaluation paths.
    #[serde(default)]
    pub near_ark_expiry: bool,
    /// v6+ (draft 5, P3): raw `kind: 8882` lock records of peer Nostracles for the locked slot,
    /// as Nostr event JSON. With this Nostracle's own lock they must make a `Cert_2`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock_records: Vec<String>,
}

/// Hard cap on optional manifest-committed early forced-exit fee (1.00% of notional).
pub const MAX_EARLY_EXIT_FEE_BPS: u16 = 100;

fn default_fee_payer_role() -> String {
    "user".to_string()
}

fn default_wipeout_threshold_bps() -> u16 {
    DEFAULT_WIPEOUT_THRESHOLD_BPS
}

fn default_side() -> String {
    "short".to_string()
}

fn default_manifest_version() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeResponse {
    pub contract_id: String,
    pub oracle_pubkey_hex: String,
    pub currency: String,
    pub live_spot_price: f64,
    pub user_payout_sats: u64,
    pub lp_payout_sats: u64,
    pub bounty_sats: u64,
    pub accrued_fiat: f64,
    pub sighash_hex: String,
    /// 64-byte BIP-340 Schnorr signature (128 hex chars) over `sighash_hex`.
    pub signature_hex: String,
    /// Txid of the signed (witness-less) dispute transaction. The single-sign lock binds this
    /// txid; empty in locks recorded before manifest v2.
    #[serde(default)]
    pub txid_hex: String,
    /// BIP-341 leaf hash of the dispute leaf this signature is for.
    #[serde(default)]
    pub leaf_hash_hex: String,
    /// Ark mode: the signature on the Ark transaction (the same as `signature_hex`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ark_signature_hex: String,
    /// Ark mode: the sighash of the checkpoint and the signature on it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ck_sighash_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ck_signature_hex: String,
    /// Draft 5, P8: an Ark lock of which only the first stage (the arkTx) was signed, recorded
    /// so since this flag exists. Older locks read `false`, so they never give way to an L1 payout.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ark_stage_one: bool,
}

/// Canonical v2/v3 dispute field: committed leaf hashes, lowercased, sorted, comma-joined.
fn canonical_leaf_hashes(req: &DisputeRequest) -> String {
    let mut hashes: Vec<String> = req
        .dispute_leaf_hashes_hex
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    hashes.sort();
    hashes.join(",")
}

/// Canonical v6 oracle pubkey list: lowercased, sorted, comma-joined.
fn canonical_oracle_pubkeys(req: &DisputeRequest) -> String {
    let mut keys: Vec<String> = req
        .oracle_pubkeys_hex
        .iter()
        .map(|k| k.trim().to_lowercase())
        .collect();
    keys.sort();
    keys.join(",")
}

/// Canonical v7 oracle payout scripts: `pubkey:l1_script:ark_script` sorted by pubkey.
fn canonical_oracle_payout_scripts(req: &DisputeRequest) -> String {
    if req.oracle_fee_sats == 0 {
        return String::new();
    }
    let mut entries: Vec<(String, String, String)> = req
        .oracle_payout_scripts
        .iter()
        .map(|e| {
            (
                e.pubkey_hex.trim().to_lowercase(),
                e.l1_script_hex.trim().to_lowercase(),
                e.ark_script_hex.trim().to_lowercase(),
            )
        })
        .filter(|(pk, _, _)| !pk.is_empty())
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
        .into_iter()
        .map(|(pk, l1, ark)| format!("{pk}:{l1}:{ark}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Compute the deterministic BIP-340 tagged hash binding all immutable contract terms and
/// payout scripts so neither party can spoof outputs: `p2pfiat/dispute-manifest/v1` over the
/// single `dispute_script_hex`, or `p2pfiat/dispute-manifest/v2..=v9` over all committed leaf hashes.
pub fn compute_manifest_hash(req: &DisputeRequest) -> [u8; 32] {
    let (tag, dispute_field) = match req.manifest_version {
        9 => (MANIFEST_TAG_V9, canonical_leaf_hashes(req)),
        8 => (MANIFEST_TAG_V8, canonical_leaf_hashes(req)),
        7 => (MANIFEST_TAG_V7, canonical_leaf_hashes(req)),
        6 => (MANIFEST_TAG_V6, canonical_leaf_hashes(req)),
        5 => (MANIFEST_TAG_V5, canonical_leaf_hashes(req)),
        4 => (MANIFEST_TAG_V4, canonical_leaf_hashes(req)),
        3 => (MANIFEST_TAG_V3, canonical_leaf_hashes(req)),
        2 => (MANIFEST_TAG_V2, canonical_leaf_hashes(req)),
        _ => (MANIFEST_TAG, req.dispute_script_hex.trim().to_lowercase()),
    };
    let notional_cents = (req.notional_fiat * 100.0).round() as i64;
    let funding_bps_x100 = (req.funding_rate_bps_per_day * 100.0).round() as i64;
    let mut canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        req.contract_id.trim(),
        req.vtxo_outpoint.trim().to_lowercase(),
        req.currency.trim().to_uppercase(),
        req.side.trim().to_lowercase(),
        req.total_collateral_sats,
        notional_cents,
        req.opened_at,
        funding_bps_x100,
        req.user_pubkey_hex.trim().to_lowercase(),
        req.lp_pubkey_hex.trim().to_lowercase(),
        req.vtxo_pk_script_hex.trim().to_lowercase(),
        dispute_field,
        req.user_payout_script_hex.trim().to_lowercase(),
        req.lp_payout_script_hex.trim().to_lowercase(),
    );
    if req.manifest_version >= 3 {
        canonical.push_str(&format!("|{}", req.ends_at));
    }
    if req.manifest_version >= 5 {
        canonical.push_str(&format!(
            "|{}|{}|{}",
            req.user_ark_script_hex.trim().to_lowercase(),
            req.lp_ark_script_hex.trim().to_lowercase(),
            req.ark_server_pubkey_hex.trim().to_lowercase(),
        ));
    }
    if req.manifest_version >= 6 {
        canonical.push_str(&format!(
            "|{}|{}|{}|{}",
            req.slot_interval_secs,
            req.oracle_quorum_threshold,
            canonical_oracle_pubkeys(req),
            req.early_exit_fee_bps,
        ));
    }
    if req.manifest_version >= 7 {
        let role = if req.fee_payer_role.trim().is_empty() {
            "user".to_string()
        } else {
            req.fee_payer_role.trim().to_lowercase()
        };
        canonical.push_str(&format!(
            "|{}|{}|{}|{}|{}|{}",
            req.opening_fee_bps,
            role,
            req.exit_reserve_sats,
            req.oracle_fee_sats,
            canonical_oracle_payout_scripts(req),
            req.wipeout_threshold_bps,
        ));
    }
    if req.manifest_version >= 8 {
        canonical.push_str(&format!(
            "|{}|{}|{}|{}",
            req.watchtower_bounty_sats,
            req.watchtower_bounty_script_hex.trim().to_lowercase(),
            req.watchtower_fee_script_hex.trim().to_lowercase(),
            req.watchtower_start_at,
        ));
    }
    if req.manifest_version >= 9 {
        canonical.push_str(&format!("|{}", req.long_exit_delay_secs));
    }
    tagged_hash(tag, canonical.as_bytes())
}

pub(crate) fn compute_manifest_hash_v6_fields(req: &DisputeRequest) -> [u8; 32] {
    compute_manifest_hash(req)
}

pub(crate) fn verify_v6_manifest_fields(
    req: &DisputeRequest,
    own_xonly: Option<&XOnlyPublicKey>,
) -> Result<()> {
    ensure!(
        req.slot_interval_secs >= 60,
        "v6 manifest requires slot_interval_secs >= 60"
    );
    ensure!(
        req.early_exit_fee_bps <= MAX_EARLY_EXIT_FEE_BPS,
        "v6 manifest early_exit_fee_bps {} exceeds cap {}",
        req.early_exit_fee_bps,
        MAX_EARLY_EXIT_FEE_BPS
    );
    ensure!(
        req.oracle_quorum_threshold >= 2,
        "v6 manifest requires oracle_quorum_threshold >= 2"
    );
    ensure!(
        req.oracle_pubkeys_hex.len() >= usize::from(req.oracle_quorum_threshold)
            && req.oracle_pubkeys_hex.len() <= 15,
        "v6 manifest oracle_pubkeys_hex count {} invalid for threshold {}",
        req.oracle_pubkeys_hex.len(),
        req.oracle_quorum_threshold
    );
    let mut seen = std::collections::BTreeSet::new();
    for raw in &req.oracle_pubkeys_hex {
        let low = raw.trim().to_lowercase();
        let bytes = hex::decode(&low).context("invalid v6 oracle_pubkey_hex")?;
        XOnlyPublicKey::from_slice(&bytes).context("invalid v6 oracle x-only pubkey")?;
        ensure!(seen.insert(low.clone()), "duplicate v6 oracle_pubkey {low}");
    }
    if let Some(own) = own_xonly {
        let own_hex = hex::encode(own.serialize());
        ensure!(
            seen.contains(&own_hex),
            "oracle {own_hex} is not in v6 manifest oracle_pubkeys_hex"
        );
    }
    Ok(())
}

pub(crate) fn verify_v7_manifest_fields(
    req: &DisputeRequest,
    own_xonly: Option<&XOnlyPublicKey>,
) -> Result<()> {
    verify_v6_manifest_fields(req, own_xonly)?;
    let role = if req.fee_payer_role.trim().is_empty() {
        "user".to_string()
    } else {
        req.fee_payer_role.trim().to_lowercase()
    };
    ensure!(
        req.opening_fee_bps <= MAX_OPENING_FEE_BPS,
        "v7 manifest opening_fee_bps {} exceeds cap {}",
        req.opening_fee_bps,
        MAX_OPENING_FEE_BPS
    );
    ensure!(
        !(req.opening_fee_bps > 0 && req.early_exit_fee_bps > 0),
        "v7 manifest cannot combine opening_fee_bps with legacy early_exit_fee_bps"
    );
    ensure!(
        role == "user" || role == "lp",
        "v7 manifest fee_payer_role must be 'user' or 'lp'"
    );
    let max_reserve = (req.total_collateral_sats / 20).saturating_add(2);
    ensure!(
        req.exit_reserve_sats <= max_reserve,
        "v7 manifest exit_reserve_sats {} exceeds per-side cap {max_reserve}",
        req.exit_reserve_sats
    );
    ensure!(
        req.oracle_fee_sats == 0
            || (MIN_ORACLE_FEE_SATS..=MAX_ORACLE_FEE_SATS).contains(&req.oracle_fee_sats),
        "v7 manifest oracle_fee_sats {} must be 0 or {}..={}",
        req.oracle_fee_sats,
        MIN_ORACLE_FEE_SATS,
        MAX_ORACLE_FEE_SATS
    );
    ensure!(
        req.wipeout_threshold_bps <= MAX_WIPEOUT_THRESHOLD_BPS,
        "v7 manifest wipeout_threshold_bps {} exceeds cap {}",
        req.wipeout_threshold_bps,
        MAX_WIPEOUT_THRESHOLD_BPS
    );
    if req.oracle_fee_sats > 0 {
        for raw_pk in &req.oracle_pubkeys_hex {
            let pk = raw_pk.trim().to_lowercase();
            let entry = req
                .oracle_payout_scripts
                .iter()
                .find(|e| e.pubkey_hex.trim().eq_ignore_ascii_case(&pk));
            let e = entry.with_context(|| {
                format!("v7 manifest with oracle_fee_sats > 0 lacks payout scripts for oracle {pk}")
            })?;
            let l1_bytes =
                hex::decode(e.l1_script_hex.trim()).context("invalid v7 oracle l1_script_hex")?;
            let ark_bytes =
                hex::decode(e.ark_script_hex.trim()).context("invalid v7 oracle ark_script_hex")?;
            ensure!(
                !l1_bytes.is_empty() && !ark_bytes.is_empty(),
                "v7 oracle payout scripts for {pk} must be non-empty"
            );
        }
    }
    if req.manifest_version >= 8 {
        verify_v8_bounty_fields(req)?;
    }
    if req.manifest_version >= 9 {
        verify_v9_lock_fields(req)?;
    }
    Ok(())
}

/// v9: the side is unambiguous, the end of the term fits an absolute time lock and the long's delay
/// fits a BIP-68 one.
fn verify_v9_lock_fields(req: &DisputeRequest) -> Result<()> {
    let side = req.side.trim().to_lowercase();
    ensure!(
        side == "long" || side == "short",
        "v9 manifest side must be 'long' or 'short'"
    );
    ensure!(
        !req.user_pubkey_hex
            .trim()
            .eq_ignore_ascii_case(req.lp_pubkey_hex.trim()),
        "v9 manifest has one key for both sides"
    );
    ensure!(
        (MIN_CLTV_TIME..=MAX_CLTV_TIME).contains(&req.ends_at),
        "v9 manifest ends_at {} is not a time a leaf can be locked to",
        req.ends_at
    );
    let steps = req.long_exit_delay_secs / 512;
    ensure!(
        (1..=0xffff).contains(&steps),
        "v9 manifest long_exit_delay_secs {} is not a delay a leaf can hold",
        req.long_exit_delay_secs
    );
    Ok(())
}

/// The key of the long side of a v9 contract, which cannot leave before `ends_at`; `None` for older
/// manifests, whose long side has no lock.
pub(crate) fn locked_long_key(req: &DisputeRequest) -> Option<String> {
    (req.manifest_version >= 9).then(|| {
        crate::blind::short_and_long_pubkeys(&req.side, &req.user_pubkey_hex, &req.lp_pubkey_hex).1
    })
}

/// v9: the long side's leaf is signed only from the end of the term on. The leaf's own time lock
/// says the same; this keeps a signature from existing before that.
pub(crate) fn check_term_over(req: &DisputeRequest, party_hex: &str, now: u64) -> Result<()> {
    if locked_long_key(req).is_some_and(|long| long == party_hex) {
        ensure!(
            now >= req.ends_at,
            "the long side is locked until {} (oracle time {now})",
            req.ends_at
        );
    }
    Ok(())
}

/// v9: an onchain leaf of the long side waits exactly as long as the manifest says, and one of the
/// short side never longer than that.
fn check_l1_leaf_lock(req: &DisputeRequest, script: &ScriptBuf, party_hex: &str) -> Result<()> {
    let Some(long) = locked_long_key(req) else {
        return Ok(());
    };
    let delay = crate::chain::leaf_delay(script)?;
    let locked = SEQUENCE_TYPE_FLAG | (req.long_exit_delay_secs / 512) as u32;
    if long == party_hex {
        ensure!(
            delay == locked,
            "the long side's leaf waits {delay}, the manifest says {locked}"
        );
    } else {
        ensure!(
            delay & SEQUENCE_TYPE_FLAG != 0 && delay <= locked,
            "the short side's leaf waits {delay}, longer than the long side's {locked}"
        );
    }
    Ok(())
}

/// v8: the bounty is within the cap and both scripts are P2TR, or there is none at all.
fn verify_v8_bounty_fields(req: &DisputeRequest) -> Result<()> {
    let bounty = req.watchtower_bounty_script_hex.trim();
    let fee = req.watchtower_fee_script_hex.trim();
    if req.watchtower_bounty_sats == 0 {
        ensure!(
            bounty.is_empty() && fee.is_empty() && req.watchtower_start_at == 0,
            "v8 manifest has watchtower terms without a bounty"
        );
        return Ok(());
    }
    let max = max_bounty_sats(req.total_collateral_sats);
    ensure!(
        (DUST_SATS..=max).contains(&req.watchtower_bounty_sats),
        "v8 manifest watchtower_bounty_sats {} must be 0 or {DUST_SATS}..={max}",
        req.watchtower_bounty_sats
    );
    ensure!(
        req.watchtower_start_at > req.opened_at,
        "v8 manifest watchtower_start_at {} is not after the opening",
        req.watchtower_start_at
    );
    for (what, raw) in [("bounty", bounty), ("fee", fee)] {
        let script = ScriptBuf::from_bytes(
            hex::decode(raw).with_context(|| format!("invalid v8 watchtower {what} script hex"))?,
        );
        ensure!(
            script.is_p2tr(),
            "v8 manifest watchtower {what} script is not P2TR"
        );
    }
    Ok(())
}

/// An onchain dispute pays either no bounty or exactly the one of its v8 manifest. Which of the two
/// depends on who put the coin onchain, and when: `crate::chain` decides that before the first signature.
fn check_bounty(req: &DisputeRequest, tx: &Transaction) -> Result<()> {
    if req.manifest_version < 8 || req.bounty_sats == 0 {
        return Ok(());
    }
    ensure!(
        req.bounty_sats == req.watchtower_bounty_sats,
        "bounty_sats {} is not the manifest's watchtower bounty of {} sats",
        req.bounty_sats,
        req.watchtower_bounty_sats
    );
    let out = tx
        .output
        .get(2)
        .context("the dispute tx has no bounty output")?;
    ensure!(
        out.value.to_sat() == req.bounty_sats
            && hex::encode(out.script_pubkey.as_bytes())
                .eq_ignore_ascii_case(req.watchtower_bounty_script_hex.trim()),
        "output[2] is not the manifest's watchtower bounty"
    );
    Ok(())
}

fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut preimage = Vec::with_capacity(64 + msg.len());
    preimage.extend_from_slice(tag_hash.as_byte_array());
    preimage.extend_from_slice(tag_hash.as_byte_array());
    preimage.extend_from_slice(msg);
    sha256::Hash::hash(&preimage).to_byte_array()
}

/// What the user signs to force an exit before the term ends.
pub fn exit_consent_hash(req: &DisputeRequest) -> [u8; 32] {
    tagged_hash(EXIT_CONSENT_TAG, &compute_manifest_hash(req))
}

/// v3: before `ends_at` only the user may force an exit. `now` is the oracle's own clock, so the
/// date in the request does not matter here. Call after `verify_manifest_signatures`.
/// v4: see `check_party`.
fn check_exit_allowed(req: &DisputeRequest, now: u64) -> Result<()> {
    if req.manifest_version < 3 {
        return Ok(());
    }
    ensure!(
        req.ends_at >= req.opened_at,
        "ends_at {} precedes opened_at {}",
        req.ends_at,
        req.opened_at
    );
    if req.manifest_version >= 4 || now >= req.ends_at {
        return Ok(());
    }
    let sig_hex = req.user_exit_sig_hex.as_deref().unwrap_or("").trim();
    ensure!(
        !sig_hex.is_empty(),
        "the term ends at {} (oracle time {now}); before that only the user may force an exit",
        req.ends_at
    );
    let sig = SchnorrSig::from_slice(&hex::decode(sig_hex).context("invalid user_exit_sig_hex")?)
        .context("invalid user exit sig")?;
    let pk_bytes = hex::decode(req.user_pubkey_hex.trim()).context("invalid user_pubkey_hex")?;
    let pk = XOnlyPublicKey::from_slice(&pk_bytes).context("invalid user x-only pubkey")?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(exit_consent_hash(req)), &pk)
        .context("user_exit_sig verification failed")?;
    Ok(())
}

pub(crate) fn verify_manifest_signatures(req: &DisputeRequest) -> Result<()> {
    ensure!(
        matches!(req.manifest_version, 1..=9),
        "unsupported manifest_version {}",
        req.manifest_version
    );
    if req.manifest_version >= 5 {
        ensure!(
            !req.user_ark_script_hex.trim().is_empty()
                && !req.lp_ark_script_hex.trim().is_empty()
                && req.ark_server_pubkey_hex.trim().len() == 64,
            "a v5+ manifest needs user_ark_script_hex, lp_ark_script_hex and ark_server_pubkey_hex"
        );
    }
    if req.manifest_version >= 7 {
        verify_v7_manifest_fields(req, None)?;
    } else if req.manifest_version >= 6 {
        verify_v6_manifest_fields(req, None)?;
    }
    ensure!(
        !crate::offchain::is_ark(req) || req.manifest_version >= 5,
        "an offchain dispute needs a v5 manifest"
    );
    let secp = Secp256k1::verification_only();
    let hash = compute_manifest_hash(req);
    let msg = Message::from_digest(hash);

    let user_pk_bytes =
        hex::decode(req.user_pubkey_hex.trim()).context("invalid user_pubkey_hex")?;
    let user_pk =
        XOnlyPublicKey::from_slice(&user_pk_bytes).context("invalid user x-only pubkey")?;
    let user_sig_bytes =
        hex::decode(req.user_manifest_sig_hex.trim()).context("invalid user_manifest_sig_hex")?;
    let user_sig = SchnorrSig::from_slice(&user_sig_bytes).context("invalid user manifest sig")?;
    secp.verify_schnorr(&user_sig, &msg, &user_pk).context(
        "user_manifest_sig verification failed — contract terms or payout scripts tampered",
    )?;

    let lp_pk_bytes = hex::decode(req.lp_pubkey_hex.trim()).context("invalid lp_pubkey_hex")?;
    let lp_pk = XOnlyPublicKey::from_slice(&lp_pk_bytes).context("invalid lp x-only pubkey")?;
    let lp_sig_bytes =
        hex::decode(req.lp_manifest_sig_hex.trim()).context("invalid lp_manifest_sig_hex")?;
    let lp_sig = SchnorrSig::from_slice(&lp_sig_bytes).context("invalid lp manifest sig")?;
    secp.verify_schnorr(&lp_sig, &msg, &lp_pk).context(
        "lp_manifest_sig verification failed — contract terms or payout scripts tampered",
    )?;

    Ok(())
}

fn parse_dispute_tx(req: &DisputeRequest) -> Result<Transaction> {
    let raw_tx_bytes = hex::decode(req.raw_tx_hex.trim()).context("invalid raw_tx_hex")?;
    deserialize(&raw_tx_bytes).context("failed to deserialize Bitcoin dispute transaction")
}

fn dispute_script(req: &DisputeRequest) -> Result<ScriptBuf> {
    let bytes = hex::decode(req.dispute_script_hex.trim()).context("invalid dispute_script_hex")?;
    ensure!(!bytes.is_empty(), "dispute_script_hex must be non-empty");
    Ok(ScriptBuf::from_bytes(bytes))
}

/// v2: the spent leaf must be one of the committed leaves and must contain this oracle's key.
/// v1: the spent leaf is the committed script itself (checked by the manifest signatures).
pub(crate) fn check_dispute_leaf(
    req: &DisputeRequest,
    oracle_xonly: &XOnlyPublicKey,
) -> Result<TapLeafHash> {
    let script = dispute_script(req)?;
    let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    if req.manifest_version < 2 {
        return Ok(leaf_hash);
    }
    let n = req.dispute_leaf_hashes_hex.len();
    ensure!(
        (1..=MAX_DISPUTE_LEAVES).contains(&n),
        "manifest v2 to v5 must commit to 1..={MAX_DISPUTE_LEAVES} dispute leaves (got {n})"
    );
    let mut committed = std::collections::BTreeSet::new();
    for h in &req.dispute_leaf_hashes_hex {
        let h = h.trim().to_lowercase();
        ensure!(
            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid committed dispute leaf hash {h:?}"
        );
        ensure!(
            committed.insert(h.clone()),
            "duplicate committed dispute leaf hash {h}"
        );
    }
    let leaf_hex = leaf_hash.to_string();
    ensure!(
        committed.contains(&leaf_hex),
        "dispute_script_hex (leaf {leaf_hex}) is not one of the manifest's committed dispute leaves"
    );
    let own = oracle_xonly.serialize();
    let has_own_key = script
        .instructions()
        .any(|ins| matches!(ins, Ok(Instruction::PushBytes(b)) if b.as_bytes() == own.as_slice()));
    ensure!(
        has_own_key,
        "dispute leaf {leaf_hex} does not contain this oracle's key {}",
        hex::encode(own)
    );
    Ok(leaf_hash)
}

/// The party key and oracle keys of a v4+ L1 dispute leaf:
/// `<csv> CSV DROP <party> CHECKSIGVERIFY (<oracle> CHECKSIGVERIFY)* <oracle> CHECKSIG`.
pub(crate) fn l1_leaf_keys(script: &ScriptBuf) -> Result<([u8; 32], Vec<[u8; 32]>)> {
    use kormir::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP};
    let ins: Vec<Instruction> = script
        .instructions()
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("undecodable leaf: {e}"))?;
    let op = |i: usize| match ins.get(i) {
        Some(Instruction::Op(o)) => Some(*o),
        _ => None,
    };
    let key = |i: usize| match ins.get(i) {
        Some(Instruction::PushBytes(b)) => <[u8; 32]>::try_from(b.as_bytes()).ok(),
        _ => None,
    };
    // a party and at least two oracles
    ensure!(
        ins.len() >= 9 && ins.len() % 2 == 1,
        "dispute leaf is not a v4 leaf"
    );
    ensure!(
        op(1) == Some(OP_CSV) && op(2) == Some(OP_DROP),
        "dispute leaf is not a v4 leaf"
    );
    let mut all_keys = Vec::with_capacity((ins.len() - 3) / 2);
    for i in (3..ins.len()).step_by(2) {
        let want = if i + 2 == ins.len() {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGVERIFY
        };
        let k = key(i).context("dispute leaf is not a v4 leaf")?;
        ensure!(op(i + 1) == Some(want), "dispute leaf is not a v4 leaf");
        all_keys.push(k);
    }
    let party = all_keys.remove(0);
    Ok((party, all_keys))
}

fn leaf_party_key(script: &ScriptBuf) -> Result<[u8; 32]> {
    l1_leaf_keys(script).map(|(party, _)| party)
}

/// Resolve sorted per-oracle fee `(script_pubkey, oracle_fee_sats)` outputs for a v7 manifest.
pub(crate) fn resolve_v7_oracle_outputs(
    req: &DisputeRequest,
    leaf_oracles: &[[u8; 32]],
    is_ark: bool,
) -> Result<Vec<(ScriptBuf, u64)>> {
    if req.manifest_version < 7 || req.oracle_fee_sats == 0 {
        return Ok(Vec::new());
    }
    let mut pub_hexes: Vec<String> = leaf_oracles.iter().map(hex::encode).collect();
    pub_hexes.sort();
    let mut outs = Vec::with_capacity(pub_hexes.len());
    for pk in pub_hexes {
        let entry = req
            .oracle_payout_scripts
            .iter()
            .find(|e| e.pubkey_hex.trim().eq_ignore_ascii_case(&pk))
            .with_context(|| format!("v7 manifest lacks payout scripts for oracle {pk}"))?;
        let raw = if is_ark {
            &entry.ark_script_hex
        } else {
            &entry.l1_script_hex
        };
        let bytes = hex::decode(raw.trim()).context("invalid v7 oracle payout script hex")?;
        ensure!(!bytes.is_empty(), "empty v7 oracle payout script for {pk}");
        outs.push((ScriptBuf::from_bytes(bytes), req.oracle_fee_sats));
    }
    Ok(outs)
}

/// v4 and v5 onchain: the leaf holds the key of the user or the LP, and that party signed exactly
/// this transaction for this leaf. The LP may from the end of the term on. Returns at once for older
/// manifests. An offchain (v5) request is checked by `crate::offchain` instead.
fn check_party(
    req: &DisputeRequest,
    tx: &Transaction,
    leaf_hash: TapLeafHash,
    now: u64,
) -> Result<()> {
    if req.manifest_version < 4 {
        return Ok(());
    }
    let script = dispute_script(req)?;
    let party = leaf_party_key(&script)?;
    check_l1_leaf_lock(req, &script, &hex::encode(party))?;
    check_term_over(req, &hex::encode(party), now)?;
    let is = |key_hex: &str| key_hex.trim().eq_ignore_ascii_case(&hex::encode(party));
    if !is(&req.user_pubkey_hex) {
        ensure!(
            is(&req.lp_pubkey_hex),
            "dispute leaf holds neither the user's nor the LP's key"
        );
        ensure!(
            req.manifest_version >= 6 || now >= req.ends_at,
            "the term ends at {} (oracle time {now}); before that only the user may force an exit",
            req.ends_at
        );
    }
    let sig_hex = req.party_sig_hex.as_deref().unwrap_or("").trim();
    ensure!(
        !sig_hex.is_empty(),
        "party_sig_hex is missing: the party of the leaf must sign the transaction first"
    );
    let sig = SchnorrSig::from_slice(&hex::decode(sig_hex).context("invalid party_sig_hex")?)
        .context("invalid party sig")?;
    let pk = XOnlyPublicKey::from_slice(&party).context("invalid party key")?;
    let msg = Message::from_digest(dispute_sighash(req, tx, leaf_hash)?);
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &pk)
        .context("party_sig verification failed")?;
    Ok(())
}

/// BIP-341 / BIP-342 Tapscript sighash (SIGHASH_DEFAULT, leaf 0xc0) for input 0.
fn dispute_sighash(
    req: &DisputeRequest,
    tx: &Transaction,
    leaf_hash: TapLeafHash,
) -> Result<[u8; 32]> {
    let vtxo_pk_bytes =
        hex::decode(req.vtxo_pk_script_hex.trim()).context("invalid vtxo_pk_script_hex")?;
    ensure!(
        !vtxo_pk_bytes.is_empty(),
        "vtxo_pk_script_hex must be non-empty"
    );
    let prevout = TxOut {
        value: Amount::from_sat(req.total_collateral_sats),
        script_pubkey: ScriptBuf::from_bytes(vtxo_pk_bytes),
    };
    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            leaf_hash,
            TapSighashType::Default,
        )
        .context("failed to compute BIP-342 tapscript sighash")?;
    Ok(sighash.to_byte_array())
}

/// Check an optional client sighash claim, then sign the oracle-computed sighash.
pub(crate) fn sign_sighash(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    sighash_bytes: [u8; 32],
) -> Result<(String, String, XOnlyPublicKey)> {
    let computed_sighash_hex = hex::encode(sighash_bytes);
    if let Some(claimed) = &req.sighash_hex {
        let trimmed = claimed.trim().to_lowercase();
        if !trimmed.is_empty() {
            ensure!(
                trimmed == computed_sighash_hex,
                "sighash mismatch: client claimed {trimmed}, oracle computed {computed_sighash_hex}"
            );
        }
    }
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, oracle_sk);
    let (xonly, _) = kp.x_only_public_key();
    let msg = Message::from_digest(sighash_bytes);
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
    secp.verify_schnorr(&sig, &msg, &xonly)
        .context("self-verification of BIP-340 dispute signature failed")?;
    Ok((computed_sighash_hex, hex::encode(sig.as_ref()), xonly))
}

pub(crate) fn oracle_xonly(oracle_sk: &SecretKey) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, oracle_sk)
        .x_only_public_key()
        .0
}

fn compute_fiat_payout_sats(target_fiat: f64, spot_price: f64, distributable: u64) -> u64 {
    let raw = ((target_fiat.max(0.01) / spot_price) * 1e8).round() as u64;
    let max_out = distributable.saturating_sub(DUST_SATS);
    raw.clamp(DUST_SATS, max_out.max(DUST_SATS))
}

fn deduct_fee_waterfall(
    fee_sats: u64,
    bearer_is_user: bool,
    mut user_res: u64,
    mut lp_res: u64,
    mut user_base: u64,
    mut lp_base: u64,
) -> Result<(u64, u64, u64, u64)> {
    let mut rem = fee_sats;
    let take_res = |rem: &mut u64, res: &mut u64| {
        let t = (*rem).min(*res);
        *res -= t;
        *rem -= t;
    };
    let take_base = |rem: &mut u64, base: &mut u64| {
        let room = base.saturating_sub(DUST_SATS);
        let t = (*rem).min(room);
        *base -= t;
        *rem -= t;
    };
    if bearer_is_user {
        take_res(&mut rem, &mut user_res);
        take_base(&mut rem, &mut user_base);
        take_res(&mut rem, &mut lp_res);
        take_base(&mut rem, &mut lp_base);
    } else {
        take_res(&mut rem, &mut lp_res);
        take_base(&mut rem, &mut lp_base);
        take_res(&mut rem, &mut user_res);
        take_base(&mut rem, &mut user_base);
    }
    ensure!(
        rem == 0,
        "insufficient collateral to cover {fee_sats} sats exit fees above dust"
    );
    Ok((user_res, lp_res, user_base, lp_base))
}

/// Exact v7 payout computation (Measures #2, #3, #8) matching `p2pFiat/mvp/web/src/dispute-exit.js`.
pub(crate) fn compute_dispute_payouts_v7(
    req: &DisputeRequest,
    live_spot_price: f64,
    forcing_party_hex: &str,
    oracle_count: usize,
    near_ark_expiry: bool,
) -> Result<(u64, u64, f64)> {
    ensure!(
        live_spot_price.is_finite() && live_spot_price > 0.0,
        "live_spot_price must be > 0"
    );
    ensure!(
        req.dispute_timestamp >= req.opened_at,
        "dispute_timestamp precedes opened_at"
    );
    ensure!(
        req.miner_fee_sats <= MAX_MINER_FEE_SATS,
        "miner_fee_sats {} exceeds maximum allowed {}",
        req.miner_fee_sats,
        MAX_MINER_FEE_SATS
    );
    let total = req.total_collateral_sats;
    let res = req.exit_reserve_sats;
    let two_res = res.checked_mul(2).context("exit_reserve_sats overflow")?;
    ensure!(
        total >= two_res + DUST_SATS * 2,
        "v7 contract pool too small after exit reserves"
    );
    let base_pool = total - two_res;
    let k = if req.oracle_fee_sats > 0 {
        oracle_count.max(usize::from(req.oracle_quorum_threshold.max(2))) as u64
    } else {
        0
    };
    let k_actual = if req.oracle_fee_sats > 0 {
        if oracle_count > 0 {
            oracle_count as u64
        } else {
            k
        }
    } else {
        0
    };
    let total_oracle_fees = req.oracle_fee_sats.saturating_mul(k_actual);
    let total_exit_fees = req.miner_fee_sats.saturating_add(total_oracle_fees);
    ensure!(
        total >= DUST_SATS * 2 + total_exit_fees + req.bounty_sats,
        "total_collateral_sats too small for miner + oracle fees and bounty above 2*dust"
    );

    let until = req.dispute_timestamp.min(req.ends_at);
    let elapsed_secs = until.saturating_sub(req.opened_at) as f64;
    let accrued_fiat =
        req.notional_fiat * (req.funding_rate_bps_per_day / 10_000.0) * (elapsed_secs / 86_400.0);

    let (raw_user_base, raw_lp_base) = if req.side.eq_ignore_ascii_case("long") {
        let lp_target = (req.notional_fiat - accrued_fiat).max(0.01);
        let lp = compute_fiat_payout_sats(lp_target, live_spot_price, base_pool);
        (base_pool - lp, lp)
    } else {
        let user_target = (req.notional_fiat + accrued_fiat).max(0.01);
        let user = compute_fiat_payout_sats(user_target, live_spot_price, base_pool);
        (user, base_pool - user)
    };

    let fp = forcing_party_hex.trim().to_lowercase();
    let lp_pk = req.lp_pubkey_hex.trim().to_lowercase();
    let forcing_is_lp = fp == lp_pk || fp == "lp";
    let counterparty_is_lp = !forcing_is_lp;

    let post_term = req.dispute_timestamp >= req.ends_at;
    let counterparty_base = if forcing_is_lp {
        raw_user_base
    } else {
        raw_lp_base
    };
    let near_wipeout = req.wipeout_threshold_bps > 0
        && u128::from(counterparty_base) * 10_000
            < u128::from(base_pool) * u128::from(req.wipeout_threshold_bps);
    let exempt = post_term || near_ark_expiry || near_wipeout;

    let mut user_base = raw_user_base;
    let mut lp_base = raw_lp_base;
    let role = if req.fee_payer_role.trim().is_empty() {
        "user".to_string()
    } else {
        req.fee_payer_role.trim().to_lowercase()
    };
    let maker_is_lp = role != "lp"; // payer == "user" => maker is "lp"
    let term_secs = req.ends_at.saturating_sub(req.opened_at).max(1);
    let elapsed = req
        .dispute_timestamp
        .saturating_sub(req.opened_at)
        .min(term_secs);
    if !exempt && req.opening_fee_bps > 0 && forcing_is_lp == maker_is_lp && elapsed < term_secs {
        let remaining_frac = (term_secs - elapsed) as f64 / term_secs as f64;
        let refund_fiat =
            req.notional_fiat * (f64::from(req.opening_fee_bps) / 10_000.0) * remaining_frac;
        let raw_refund = ((refund_fiat.max(0.0) / live_spot_price) * 1e8).round() as u64;
        if maker_is_lp {
            let refund = raw_refund.min(lp_base.saturating_sub(DUST_SATS));
            user_base += refund;
            lp_base -= refund;
        } else {
            let refund = raw_refund.min(user_base.saturating_sub(DUST_SATS));
            lp_base += refund;
            user_base -= refund;
        }
    }

    let bearer_is_user = if exempt {
        !counterparty_is_lp
    } else {
        !forcing_is_lp
    };
    let (user_res, lp_res, user_b, lp_b) = deduct_fee_waterfall(
        total_exit_fees,
        bearer_is_user,
        res,
        res,
        user_base,
        lp_base,
    )?;
    // v8: the watchtower kept the coin of both, so each pays half (the odd sat is the user's)
    let lp_half = req.bounty_sats / 2;
    let (user_res, lp_res, user_b, lp_b) = deduct_fee_waterfall(
        req.bounty_sats - lp_half,
        true,
        user_res,
        lp_res,
        user_b,
        lp_b,
    )?;
    let (user_res, lp_res, user_b, lp_b) =
        deduct_fee_waterfall(lp_half, false, user_res, lp_res, user_b, lp_b)?;
    Ok((user_b + user_res, lp_b + lp_res, accrued_fiat))
}

/// Independently compute fair `(user_payout_sats, lp_payout_sats, accrued_fiat)` at `live_spot_price`.
pub fn compute_dispute_payouts(
    req: &DisputeRequest,
    live_spot_price: f64,
) -> Result<(u64, u64, f64)> {
    if req.manifest_version >= 7 {
        let party = dispute_script(req)
            .ok()
            .and_then(|s| leaf_party_key(&s).ok())
            .map(hex::encode)
            .unwrap_or_else(|| req.user_pubkey_hex.clone());
        return compute_dispute_payouts_v7(
            req,
            live_spot_price,
            &party,
            usize::from(req.oracle_quorum_threshold),
            req.near_ark_expiry,
        );
    }
    if !live_spot_price.is_finite() || live_spot_price <= 0.0 {
        bail!("live_spot_price must be > 0");
    }
    if req.dispute_timestamp < req.opened_at {
        bail!("dispute_timestamp precedes opened_at");
    }
    if req.miner_fee_sats > MAX_MINER_FEE_SATS {
        bail!(
            "miner_fee_sats {} exceeds maximum allowed {}",
            req.miner_fee_sats,
            MAX_MINER_FEE_SATS
        );
    }
    if req.total_collateral_sats < req.bounty_sats + req.miner_fee_sats + DUST_SATS * 2 {
        bail!("total_collateral_sats too small after watchtower bounty and miner fee");
    }
    let distributable = req.total_collateral_sats - req.bounty_sats - req.miner_fee_sats;
    // v3 and v4: funding stops at the end of the term
    let until = if req.manifest_version >= 3 {
        req.dispute_timestamp.min(req.ends_at)
    } else {
        req.dispute_timestamp
    };
    let elapsed_secs = until.saturating_sub(req.opened_at) as f64;
    let accrued_fiat =
        req.notional_fiat * (req.funding_rate_bps_per_day / 10_000.0) * (elapsed_secs / 86_400.0);
    let early_exit_fee_fiat = if req.manifest_version >= 6
        && req.early_exit_fee_bps > 0
        && req.dispute_timestamp < req.ends_at
    {
        req.notional_fiat * (f64::from(req.early_exit_fee_bps) / 10_000.0)
    } else {
        0.0
    };

    let (user_sats, lp_sats) = if req.side.eq_ignore_ascii_case("long") {
        let lp_target = (req.notional_fiat - accrued_fiat - early_exit_fee_fiat).max(0.01);
        let lp = compute_fiat_payout_sats(lp_target, live_spot_price, distributable);
        (distributable - lp, lp)
    } else {
        let user_target = (req.notional_fiat + accrued_fiat - early_exit_fee_fiat).max(0.01);
        let user = compute_fiat_payout_sats(user_target, live_spot_price, distributable);
        (user, distributable - user)
    };
    Ok((user_sats, lp_sats, accrued_fiat))
}

/// Enforce exact v6/v7 payout (`±PAYOUT_TOLERANCE_SATS` rounding, zero ±1% band) at `slot_price`.
pub(crate) fn check_exact_payout_ctx(
    req: &DisputeRequest,
    actual_user: u64,
    slot_price: f64,
    forcing_party_hex: &str,
    oracle_count: usize,
    near_ark_expiry: bool,
) -> Result<f64> {
    let (expected_user, _expected_lp, accrued_fiat) = if req.manifest_version >= 7 {
        compute_dispute_payouts_v7(
            req,
            slot_price,
            forcing_party_hex,
            oracle_count,
            near_ark_expiry,
        )?
    } else {
        compute_dispute_payouts(req, slot_price)?
    };
    let min_user = expected_user.saturating_sub(PAYOUT_TOLERANCE_SATS);
    let max_user = expected_user.saturating_add(PAYOUT_TOLERANCE_SATS);
    ensure!(
        actual_user >= min_user && actual_user <= max_user,
        "v{} exact payout mismatch: tx has {actual_user} sats, expected {expected_user} sats (+/- {PAYOUT_TOLERANCE_SATS}) at slot price {slot_price:.2}",
        req.manifest_version
    );
    Ok(accrued_fiat)
}

/// Independently verify the 2-party signed Contract Manifest, verify tx outputs against
/// the live fair payout (±1% volatility band for v1..=v5, or exact ±1 sat for v6/v7), recompute
/// the BIP-342 Tapscript sighash, and sign with BIP-340 Schnorr.
pub fn evaluate_and_sign_dispute(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
) -> Result<DisputeResponse> {
    evaluate_and_sign_dispute_ctx(
        oracle_sk,
        req,
        live_spot_price,
        min_fee_sats,
        now,
        None,
        None,
    )
}

pub(crate) fn evaluate_and_sign_dispute_ctx(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
    forcing_party_override: Option<&str>,
    near_ark_expiry_override: Option<bool>,
) -> Result<DisputeResponse> {
    ensure!(
        req.dispute_timestamp <= now.saturating_add(MAX_FUTURE_SECS),
        "dispute_timestamp {} is in the future (oracle time {now})",
        req.dispute_timestamp
    );
    ensure!(
        req.manifest_version >= 6 || req.dispute_timestamp >= now.saturating_sub(MAX_AGE_SECS),
        "dispute_timestamp {} is too old (oracle time {now}, at most {MAX_AGE_SECS} s)",
        req.dispute_timestamp
    );
    let max_bounty = max_bounty_sats(req.total_collateral_sats);
    ensure!(
        req.bounty_sats <= max_bounty,
        "bounty_sats {} exceeds maximum allowed {max_bounty}",
        req.bounty_sats
    );
    ensure!(
        !matches!(req.manifest_version, 4..=7) || req.bounty_sats == 0,
        "a v4 to v7 dispute pays no bounty"
    );
    if req.fee_paid_sats < min_fee_sats {
        bail!(
            "dispute fee too low: paid {} sats, minimum {} sats",
            req.fee_paid_sats,
            min_fee_sats
        );
    }

    // 1. Cryptographically verify BOTH User and LP signed the exact contract manifest,
    //    and (v2+) that the spent leaf is a committed leaf holding this oracle's key
    verify_manifest_signatures(req)?;
    check_exit_allowed(req, now)?;
    if crate::offchain::is_ark(req) {
        if req.manifest_version >= 6 {
            return crate::offchain::evaluate_and_sign_exact_ctx(
                oracle_sk,
                req,
                live_spot_price,
                now,
                forcing_party_override,
                near_ark_expiry_override,
            );
        }
        return crate::offchain::evaluate_and_sign(oracle_sk, req, live_spot_price, now);
    }
    let leaf_hash = check_dispute_leaf(req, &oracle_xonly(oracle_sk))?;
    check_party(req, &parse_dispute_tx(req)?, leaf_hash, now)?;

    let (leaf_party_hex, oracle_outs) = if req.manifest_version >= 4 {
        let (party, leaf_oracles) = l1_leaf_keys(&dispute_script(req)?)?;
        let outs = resolve_v7_oracle_outputs(req, &leaf_oracles, false)?;
        (hex::encode(party), outs)
    } else {
        (req.user_pubkey_hex.clone(), Vec::new())
    };
    let forcing_hex = forcing_party_override.unwrap_or(&leaf_party_hex);
    let effective_near_expiry = near_ark_expiry_override.unwrap_or(req.near_ark_expiry);
    let total_oracle_fees: u64 = oracle_outs.iter().map(|(_, a)| *a).sum();

    // 2. Deserialize and validate the Bitcoin transaction structure & spent outpoint
    let tx = parse_dispute_tx(req)?;
    ensure!(
        tx.input.len() == 1,
        "dispute tx must have exactly 1 input (got {})",
        tx.input.len()
    );
    let expected_outpoint = OutPoint::from_str(req.vtxo_outpoint.trim())
        .context("invalid vtxo_outpoint (expected txid:vout)")?;
    ensure!(
        tx.input[0].previous_output == expected_outpoint,
        "input[0] outpoint {} does not match signed manifest vtxo_outpoint {}",
        tx.input[0].previous_output,
        expected_outpoint
    );
    let expected_outs = 2 + usize::from(req.bounty_sats > 0) + oracle_outs.len();
    ensure!(
        tx.output.len() == expected_outs,
        "dispute tx must have exactly {expected_outs} outputs (got {})",
        tx.output.len()
    );

    // 3. Verify output amounts: exact (±1 sat) for v6/v7, ±1% band for v1..=v5.
    let actual_user = tx.output[0].value.to_sat();
    let actual_lp = tx.output[1].value.to_sat();
    let accrued_fiat = if req.manifest_version >= 6 {
        check_exact_payout_ctx(
            req,
            actual_user,
            live_spot_price,
            forcing_hex,
            oracle_outs.len(),
            effective_near_expiry,
        )?
    } else {
        let (expected_user, _expected_lp, accrued) = compute_dispute_payouts(req, live_spot_price)?;
        let (user_lo, _, _) =
            compute_dispute_payouts(req, live_spot_price * (1.0 - MAX_SPOT_DRIFT_RATIO))?;
        let (user_hi, _, _) =
            compute_dispute_payouts(req, live_spot_price * (1.0 + MAX_SPOT_DRIFT_RATIO))?;
        let min_user = user_lo.min(user_hi).saturating_sub(PAYOUT_TOLERANCE_SATS);
        let max_user = user_lo.max(user_hi).saturating_add(PAYOUT_TOLERANCE_SATS);
        ensure!(
            actual_user >= min_user && actual_user <= max_user,
            "output[0] user payout mismatch: tx has {actual_user} sats, fair band is [{min_user}..={max_user}] (center {expected_user}) at spot {live_spot_price:.2}"
        );
        accrued
    };
    check_bounty(req, &tx)?;
    if req.bounty_sats > 0 {
        let actual_bounty = tx.output[2].value.to_sat();
        ensure!(
            actual_bounty == req.bounty_sats,
            "output[2] watchtower bounty mismatch: tx has {actual_bounty} sats, expected {} sats",
            req.bounty_sats
        );
    }
    let oracle_start = 2 + usize::from(req.bounty_sats > 0);
    for (idx, (exp_script, exp_amt)) in oracle_outs.iter().enumerate() {
        let out = &tx.output[oracle_start + idx];
        ensure!(
            out.script_pubkey == *exp_script && out.value.to_sat() == *exp_amt,
            "output[{}] oracle fee mismatch: got {} sats / {}, expected {} sats / {}",
            oracle_start + idx,
            out.value.to_sat(),
            hex::encode(out.script_pubkey.as_bytes()),
            exp_amt,
            hex::encode(exp_script.as_bytes())
        );
    }
    ensure!(
        actual_user + actual_lp + req.bounty_sats + total_oracle_fees + req.miner_fee_sats
            == req.total_collateral_sats,
        "dispute tx outputs + fees ({}) must exactly equal total_collateral_sats ({})",
        actual_user + actual_lp + req.bounty_sats + total_oracle_fees + req.miner_fee_sats,
        req.total_collateral_sats
    );

    // 4. Enforce exact match between tx output scripts and the 2-party signed manifest scripts
    let u_bytes =
        hex::decode(req.user_payout_script_hex.trim()).context("invalid user_payout_script_hex")?;
    let l_bytes =
        hex::decode(req.lp_payout_script_hex.trim()).context("invalid lp_payout_script_hex")?;
    ensure!(
        !u_bytes.is_empty() && !l_bytes.is_empty(),
        "payout scripts must be non-empty"
    );
    ensure!(
        tx.output[0].script_pubkey.as_bytes() == u_bytes.as_slice(),
        "output[0] script_pubkey does not match manifest user_payout_script_hex"
    );
    ensure!(
        tx.output[1].script_pubkey.as_bytes() == l_bytes.as_slice(),
        "output[1] script_pubkey does not match manifest lp_payout_script_hex"
    );

    // 5. Independently compute the BIP-341 / BIP-342 Tapscript sighash (SIGHASH_DEFAULT, leaf 0xc0)
    // 6. Sign ONLY the oracle-computed BIP-342 sighash with BIP-340 Schnorr
    let sighash_bytes = dispute_sighash(req, &tx, leaf_hash)?;
    let (computed_sighash_hex, signature_hex, xonly) = sign_sighash(oracle_sk, req, sighash_bytes)?;

    Ok(DisputeResponse {
        contract_id: req.contract_id.clone(),
        oracle_pubkey_hex: hex::encode(xonly.serialize()),
        currency: req.currency.to_uppercase(),
        live_spot_price,
        user_payout_sats: actual_user,
        lp_payout_sats: actual_lp,
        bounty_sats: req.bounty_sats,
        accrued_fiat,
        sighash_hex: computed_sighash_hex,
        signature_hex,
        txid_hex: tx.compute_txid().to_string(),
        leaf_hash_hex: leaf_hash.to_string(),
        ark_signature_hex: String::new(),
        ck_sighash_hex: String::new(),
        ck_signature_hex: String::new(),
        ark_stage_one: false,
    })
}

/// NIP-17 RPC envelope compatible with p2pFiat's `Nip17Peer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeRpcRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(rename = "reqId")]
    pub req_id: String,
    pub method: String,
    pub params: DisputeRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeRpcResponse {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(rename = "reqId")]
    pub req_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<DisputeResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Try to parse a NIP-17 rumor content string as a `sign_dispute` RPC request.
/// Returns `None` for unrelated DMs so other NIP-17 traffic is ignored cleanly.
pub fn parse_dispute_rpc(content: &str) -> Option<DisputeRpcRequest> {
    let v: serde_json::Value = serde_json::from_str(content).ok()?;
    if v.get("type")?.as_str()? != "p2pfiat-rpc-req" {
        return None;
    }
    if v.get("method")?.as_str()? != "sign_dispute" {
        return None;
    }
    serde_json::from_value(v).ok()
}

/// Evaluate & sign a dispute with a persistent 1-transaction-per-`vtxo_outpoint` lock.
///
/// Security invariants:
/// - Verifies BOTH User and LP manifest signatures *before* checking/recording the lock
///   (so an unauthenticated attacker cannot DoS-lock a legitimate contract's outpoint).
/// - If `vtxo_outpoint` was already signed:
///   - For the **same unsigned transaction** (same txid), signs the requested leaf: the cached
///     leaf again (idempotent, safe against Nostr relay retries), or another committed v2 leaf so
///     a different k-subset of online oracles can complete the quorum. Payouts are not re-priced:
///     the transaction was approved when the lock was taken, so no new economic option exists.
///   - Rejects any *different* transaction (eliminates the free-option / cherry-picking attack
///     across multiple timestamps or spot prices).
///   - Locks recorded before manifest v2 carry no txid and fall back to comparing sighashes.
pub fn evaluate_and_sign_dispute_locked(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
    storage: &crate::storage::FileStorage,
) -> Result<DisputeResponse> {
    // 1. Always verify 2-party manifest first so forged requests cannot touch the lock table
    verify_manifest_signatures(req)?;
    check_exit_allowed(req, now)?;

    // 2. Check existing single-sign lock for this vtxo_outpoint
    if let Some(existing) = storage.get_dispute_lock(&req.vtxo_outpoint) {
        // An Ark lock and an L1 lock never complete each other's payouts. The only way across is
        // an Ark stage-1 lock giving way to the L1 payout (draft 5, P8).
        let ark_lock = !existing.ark_signature_hex.is_empty();
        if crate::offchain::is_ark(req) {
            ensure!(
                ark_lock,
                "vtxo_outpoint {} already signed for dispute tx {} onchain; no Ark payout",
                req.vtxo_outpoint,
                existing.txid_hex
            );
            // the release of the checkpoint is stored by the caller once it is published, see
            // `note_checkpoint_released`
            return crate::offchain::resign_locked(oracle_sk, req, existing, now);
        }
        if ark_lock {
            ensure!(
                req.manifest_version >= 6 && is_ark_stage_one(&existing),
                "vtxo_outpoint {} already signed for dispute tx {} (sighash {}) on Arkade; single-sign lock prevents cherry-picking",
                req.vtxo_outpoint,
                existing.txid_hex,
                existing.sighash_hex
            );
            return ark_lock_to_l1(oracle_sk, req, &existing, min_fee_sats, now, storage);
        }
        let tx = parse_dispute_tx(req)?;
        let leaf_hash = check_dispute_leaf(req, &oracle_xonly(oracle_sk))?;
        check_party(req, &tx, leaf_hash, now)?;
        let sighash_bytes = dispute_sighash(req, &tx, leaf_hash)?;
        let txid = tx.compute_txid().to_string();
        let mut same_tx = if existing.txid_hex.is_empty() {
            hex::encode(sighash_bytes) == existing.sighash_hex
        } else {
            txid == existing.txid_hex
        };
        if !same_tx
            // v9: the leaves of the two sides wait for different times, so the transaction of one
            // side has another sequence, and txid, than the other's with the same payouts
            && ((req.manifest_version >= 7 && req.oracle_fee_sats > 0) || req.manifest_version >= 9)
            && leaf_hash.to_string() != existing.leaf_hash_hex
            // the leaf's own sequence, no lock time, no dust: as for a first signature
            && crate::chain::check_broadcastable(req).is_ok()
        {
            // v7 Round-2 fallback: a fallback leaf pays a different k-subset of oracles, changing
            // output[2..] scripts and txid, while preserving exact user & LP payouts.
            let expected_outpoint = OutPoint::from_str(req.vtxo_outpoint.trim())
                .context("invalid vtxo_outpoint (expected txid:vout)")?;
            let (_party, leaf_oracles) = l1_leaf_keys(&dispute_script(req)?)?;
            let oracle_outs = resolve_v7_oracle_outputs(req, &leaf_oracles, false)?;
            let total_oracle_fees: u64 = oracle_outs.iter().map(|(_, a)| *a).sum();
            let oracle_start = 2 + usize::from(req.bounty_sats > 0);
            let u_bytes = hex::decode(req.user_payout_script_hex.trim())
                .context("invalid user_payout_script_hex")?;
            let l_bytes = hex::decode(req.lp_payout_script_hex.trim())
                .context("invalid lp_payout_script_hex")?;
            let valid_fallback = tx.input.len() == 1
                && tx.input[0].previous_output == expected_outpoint
                && req.bounty_sats == existing.bounty_sats
                && check_bounty(req, &tx).is_ok()
                && tx.output.len() == oracle_start + oracle_outs.len()
                && tx.output[0].script_pubkey.as_bytes() == u_bytes.as_slice()
                && tx.output[1].script_pubkey.as_bytes() == l_bytes.as_slice()
                && tx.output[0].value.to_sat() == existing.user_payout_sats
                && tx.output[1].value.to_sat() == existing.lp_payout_sats
                && oracle_outs.iter().enumerate().all(|(i, (s, amt))| {
                    let out = &tx.output[oracle_start + i];
                    out.script_pubkey == *s && out.value.to_sat() == *amt
                })
                && [
                    existing.lp_payout_sats,
                    req.bounty_sats,
                    total_oracle_fees,
                    req.miner_fee_sats,
                ]
                .iter()
                .try_fold(existing.user_payout_sats, |sum, x| sum.checked_add(*x))
                    == Some(req.total_collateral_sats);
            if valid_fallback {
                same_tx = true;
            }
        }
        if !same_tx {
            let locked_tx = if existing.txid_hex.is_empty() {
                "(pre-v2 lock)"
            } else {
                existing.txid_hex.as_str()
            };
            bail!(
                "vtxo_outpoint {} already signed for dispute tx {} (sighash {}); single-sign lock prevents cherry-picking",
                req.vtxo_outpoint,
                locked_tx,
                existing.sighash_hex
            );
        }
        let (sighash_hex, signature_hex, xonly) = sign_sighash(oracle_sk, req, sighash_bytes)?;
        return Ok(DisputeResponse {
            oracle_pubkey_hex: hex::encode(xonly.serialize()),
            sighash_hex,
            signature_hex,
            txid_hex: txid,
            leaf_hash_hex: leaf_hash.to_string(),
            ..existing
        });
    }

    // 3. Evaluate, sign, and atomically persist the lock before returning the signature.
    //    For v6/v7 Blind Oracles, require the Phase-1 ExitRequestLock and derive the exact slot price
    //    from the quorum's published kind:88/89 attestations rather than live spot.
    let mut forcing_override: Option<String> = None;
    let mut near_expiry_override: Option<bool> = None;
    let mut slot_to_freeze: Option<crate::blind::SlotPrice> = None;
    let effective_price = if req.manifest_version >= 6 {
        let own = oracle_xonly(oracle_sk);
        if req.manifest_version >= 7 {
            verify_v7_manifest_fields(req, Some(&own))?;
        } else {
            verify_v6_manifest_fields(req, Some(&own))?;
        }
        let lock = storage.get_exit_lock(&req.vtxo_outpoint).with_context(|| {
            format!(
                "v{} blind oracle dispute for {} requires a locked Phase-1 exit request first",
                req.manifest_version, req.vtxo_outpoint
            )
        })?;
        ensure!(
            lock.manifest_hash_hex == hex::encode(compute_manifest_hash_v6_fields(req)),
            "the dispute is for another contract than the Phase-1 exit lock of {}",
            req.vtxo_outpoint
        );
        forcing_override = Some(lock.requester_pubkey_hex.clone());
        near_expiry_override = Some(lock.near_ark_expiry);
        ensure!(
            req.target_slot_epoch == lock.target_slot_epoch
                && req.dispute_timestamp == lock.target_slot_epoch,
            "v{} dispute timestamp ({}) and target_slot_epoch ({}) must match locked slot {}",
            req.manifest_version,
            req.dispute_timestamp,
            req.target_slot_epoch,
            lock.target_slot_epoch
        );
        // Draft 5, P5: never a fenced slot (the lock cannot name one; this guards the storage).
        ensure!(
            !storage.is_fenced(&req.vtxo_outpoint, lock.target_slot_epoch),
            "slot {} of {} is fenced; this Nostracle never signs it",
            lock.target_slot_epoch,
            req.vtxo_outpoint
        );
        // Part C, 3.6: a peer says the others fenced it while this Nostracle was away.
        ensure!(
            storage
                .doubt_on(&req.vtxo_outpoint, lock.target_slot_epoch)
                .is_none(),
            "a peer says slot {} of {} was fenced while this Nostracle was away; not signing it",
            lock.target_slot_epoch,
            req.vtxo_outpoint
        );
        // Part C, B1: a slot committed for one requester is never signed for the other. The
        // requester sets who pays the fees, so that would be a second payout.
        if let Some(r) = storage.committed_requester(&req.vtxo_outpoint, lock.target_slot_epoch) {
            ensure!(
                r.eq_ignore_ascii_case(lock.requester_pubkey_hex.trim()),
                "slot {} of {} is committed for requester {r}; not signing it for {}",
                lock.target_slot_epoch,
                req.vtxo_outpoint,
                lock.requester_pubkey_hex
            );
        }
        // Part C: promised to another slot since this lock, by a peer's intent or a round.
        if let Some((c, _)) = storage.commitment(&req.vtxo_outpoint) {
            ensure!(
                c == lock.target_slot_epoch,
                "slot {c} of {} is committed; not signing slot {}",
                req.vtxo_outpoint,
                lock.target_slot_epoch
            );
        }
        // Draft 5, P3: a payout for a slot needs the locks of enough Nostracles on it (`Cert_2`):
        // this one's plus its peers' signed `kind: 8882` records, for the same requester.
        let need = crate::blind::cert_size(req.oracle_quorum_threshold);
        let have = 1 + crate::blind::cert_peers(
            req,
            lock.target_slot_epoch,
            &lock.requester_pubkey_hex,
            &hex::encode(own.serialize()),
            &req.lock_records,
        )
        .len();
        ensure!(
            have >= need,
            "slot {} has the locks of {have} Nostracle(s); a payout needs {need} (Cert_2)",
            lock.target_slot_epoch
        );
        let fiat = crate::price::Fiat::from_code(req.currency.trim())
            .with_context(|| format!("unsupported currency {}", req.currency))?;
        let ev_id = format!("{}-{}", fiat.pair(), lock.target_slot_epoch);
        let own_attested = storage
            .list_events()
            .into_iter()
            .find(|e| e.event_id == ev_id)
            .and_then(|e| e.attestation())
            .and_then(|att| crate::social::decode_attested_price(&att).ok());
        let sp = crate::blind::slot_price(
            &req.currency,
            lock.target_slot_epoch,
            &req.oracle_pubkeys_hex,
            req.oracle_quorum_threshold,
            &req.slot_attestations,
            &hex::encode(own.serialize()),
            own_attested,
            now,
            storage,
        )?;
        slot_to_freeze = Some(sp.clone());
        sp.price
    } else {
        live_spot_price
    };

    let resp = evaluate_and_sign_dispute_ctx(
        oracle_sk,
        req,
        effective_price,
        min_fee_sats,
        now,
        forcing_override.as_deref(),
        near_expiry_override,
    )?;
    // P1: the set this signature uses is frozen for the slot, before the lock is stored.
    if let Some(sp) = &slot_to_freeze {
        crate::blind::freeze_slot_price(storage, sp)?;
    }
    // A first signature that already releases the checkpoint is stored as stage 1 until the
    // release is published (`note_checkpoint_released`).
    let mut to_store = resp.clone();
    if crate::offchain::is_ark(req) && !to_store.ck_signature_hex.is_empty() {
        to_store.ck_signature_hex.clear();
        to_store.ark_stage_one = true;
    }
    let stored = storage.record_dispute_lock(&req.vtxo_outpoint, to_store.clone())?;
    if stored.txid_hex != to_store.txid_hex || stored.sighash_hex != to_store.sighash_hex {
        return Ok(stored);
    }
    Ok(resp)
}

/// Store that the checkpoint of an Ark lock is released: the Ark payout can complete from then
/// on, so the lock no longer gives way to an L1 payout (draft 5, P8). Also when the release is for
/// a v7 Round-2 fallback leaf, whose Ark transaction has another txid than the stage-1 lock.
/// Returns whether this call moved the lock out of stage 1, so only that move is undone when
/// publishing fails (`note_checkpoint_withheld`).
pub fn note_checkpoint_released(
    storage: &crate::storage::FileStorage,
    vtxo_outpoint: &str,
    res: &DisputeResponse,
) -> Result<bool> {
    if res.ck_signature_hex.is_empty() {
        return Ok(false);
    }
    match storage.get_dispute_lock(vtxo_outpoint) {
        Some(lock) if is_ark_stage_one(&lock) => {
            let mut done = res.clone();
            done.ark_stage_one = false;
            storage.replace_dispute_lock(vtxo_outpoint, done)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Undo `note_checkpoint_released` when the release could not be published: nobody holds the
/// checkpoint signature, so the lock is at stage 1 again and can give way to an L1 payout. Only
/// for the release `res` itself, which `note_checkpoint_released` stored as the lock.
pub fn note_checkpoint_withheld(
    storage: &crate::storage::FileStorage,
    vtxo_outpoint: &str,
    res: &DisputeResponse,
) -> Result<()> {
    if let Some(lock) = storage.get_dispute_lock(vtxo_outpoint) {
        if !lock.ark_signature_hex.is_empty()
            && !lock.ck_signature_hex.is_empty()
            && lock.txid_hex == res.txid_hex
            && lock.ck_signature_hex == res.ck_signature_hex
        {
            let mut back = lock;
            back.ck_signature_hex.clear();
            back.ark_stage_one = true;
            storage.replace_dispute_lock(vtxo_outpoint, back)?;
        }
    }
    Ok(())
}

/// An Ark lock of which only the first stage (the arkTx) was signed: the checkpoint signature was
/// withheld, so the Ark payout cannot complete without this Nostracle.
pub fn is_ark_stage_one(lock: &DisputeResponse) -> bool {
    lock.ark_stage_one && !lock.ark_signature_hex.is_empty() && lock.ck_signature_hex.is_empty()
}

/// Draft 5, P8 (gap D): an Ark stage-1 lock gives way to the L1 payout of the same coin, for the
/// same slot and at the price frozen in the lock, once the coin is onchain past its exit delay
/// (the caller checks that, see `is_first_signature`). The L1 payout then replaces the lock, so
/// the Ark payout can never complete with this Nostracle.
fn ark_lock_to_l1(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    ark_lock: &DisputeResponse,
    min_fee_sats: u64,
    now: u64,
    storage: &crate::storage::FileStorage,
) -> Result<DisputeResponse> {
    let own = oracle_xonly(oracle_sk);
    if req.manifest_version >= 7 {
        verify_v7_manifest_fields(req, Some(&own))?;
    } else {
        verify_v6_manifest_fields(req, Some(&own))?;
    }
    let lock = storage
        .get_exit_lock(&req.vtxo_outpoint)
        .context("an Ark lock without its Phase-1 exit request")?;
    ensure!(
        req.target_slot_epoch == lock.target_slot_epoch
            && req.dispute_timestamp == lock.target_slot_epoch,
        "the L1 payout must be for the slot of the Ark lock ({}), not {}",
        lock.target_slot_epoch,
        req.target_slot_epoch
    );
    ensure!(
        ark_lock.live_spot_price > 0.0,
        "the Ark lock carries no price"
    );
    let resp = evaluate_and_sign_dispute_ctx(
        oracle_sk,
        req,
        ark_lock.live_spot_price,
        min_fee_sats,
        now,
        Some(&lock.requester_pubkey_hex),
        Some(lock.near_ark_expiry),
    )?;
    storage.replace_dispute_lock(&req.vtxo_outpoint, resp)
}

/// Whether signing this request would be the first signature for its coin. Requests that will be
/// refused anyway are an error, so they cost no lookups.
pub fn is_first_signature(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    now: u64,
    storage: &crate::storage::FileStorage,
) -> Result<bool> {
    verify_manifest_signatures(req)?;
    check_exit_allowed(req, now)?;
    if req.manifest_version >= 6 {
        if req.manifest_version >= 7 {
            verify_v7_manifest_fields(req, Some(&oracle_xonly(oracle_sk)))?;
        } else {
            verify_v6_manifest_fields(req, Some(&oracle_xonly(oracle_sk)))?;
        }
        let lock = storage
            .get_exit_lock(&req.vtxo_outpoint)
            .context("v6 blind oracle dispute requires a locked Phase-1 exit request first")?;
        ensure!(
            now >= lock.target_slot_epoch,
            "target slot {} has not matured yet",
            lock.target_slot_epoch
        );
    }
    if crate::offchain::is_ark(req) {
        crate::offchain::check_party(req, &oracle_xonly(oracle_sk), now)?;
    } else {
        let leaf_hash = check_dispute_leaf(req, &oracle_xonly(oracle_sk))?;
        check_party(req, &parse_dispute_tx(req)?, leaf_hash, now)?;
    }
    // Two more requests need the chain check again (draft 5, P8):
    // - an L1 payout against an Ark stage-1 lock: the coin must be onchain past its delay;
    // - the release of the checkpoint for a stage-1 lock: the coin must still be offchain.
    Ok(match storage.get_dispute_lock(&req.vtxo_outpoint) {
        None => true,
        Some(lock) if is_ark_stage_one(&lock) => {
            if crate::offchain::is_ark(req) {
                crate::offchain::is_ark_checkpoint_stage(req)
            } else {
                req.manifest_version >= 6
            }
        }
        Some(_) => false,
    })
}

/// Kind of the public record of a dispute signature.
pub const KIND_DISPUTE_SIGNATURE: u16 = 8881;

/// The public record of a signature, as (outpoint, content). With k of them (v4: they carry the
/// party's signature too) anyone can finish and
/// broadcast the payout, so whoever asked for the signatures cannot keep them to themselves.
pub fn signature_record(req: &DisputeRequest, res: &DisputeResponse) -> (String, String) {
    let outpoint = req.vtxo_outpoint.trim().to_lowercase();
    let content = serde_json::json!({
        "type": "p2pfiat-dispute-signature",
        "vtxo_outpoint": outpoint,
        "contract_id": req.contract_id,
        "oracle_pubkey_hex": res.oracle_pubkey_hex,
        "txid_hex": res.txid_hex,
        "raw_tx_hex": req.raw_tx_hex.trim().to_lowercase(),
        "dispute_timestamp": req.dispute_timestamp,
        "dispute_script_hex": req.dispute_script_hex.trim().to_lowercase(),
        "leaf_hash_hex": res.leaf_hash_hex,
        "sighash_hex": res.sighash_hex,
        "signature_hex": res.signature_hex,
        "party_sig_hex": req.party_sig_hex.as_deref().map(|s| s.trim().to_lowercase()),
    });
    let mut content = content;
    if req.manifest_version >= 6 {
        // Draft 5, P5 and P6: the slot, its `Cert_2` and its prices, so a peer can check that this
        // slot was signed as an honest Nostracle would, and never let it give way.
        content["target_slot_epoch"] = serde_json::json!(req.target_slot_epoch);
        content["lock_records"] = serde_json::json!(req.lock_records);
        content["slot_attestations"] = serde_json::json!(req.slot_attestations);
    }
    if crate::offchain::is_ark(req) {
        // with these, anyone can finish the offchain dispute and submit it to Arkade
        content["dispute_mode"] = serde_json::json!(crate::offchain::ARK_MODE);
        content["raw_ck_tx_hex"] = serde_json::json!(req.raw_ck_tx_hex.trim().to_lowercase());
        content["checkpoint_tapscript_hex"] =
            serde_json::json!(req.checkpoint_tapscript_hex.trim().to_lowercase());
        content["ck_sighash_hex"] = serde_json::json!(res.ck_sighash_hex);
        content["ck_signature_hex"] = serde_json::json!(res.ck_signature_hex);
        content["party_ark_sig_hex"] = serde_json::json!(req
            .party_ark_sig_hex
            .as_deref()
            .map(|s| s.trim().to_lowercase()));
        content["party_ck_sig_hex"] = serde_json::json!(req
            .party_ck_sig_hex
            .as_deref()
            .map(|s| s.trim().to_lowercase()));
        if !res.ck_signature_hex.is_empty() && !req.final_ark_tx_b64.trim().is_empty() {
            content["final_ark_tx_b64"] = serde_json::json!(req.final_ark_tx_b64.trim());
        }
    }
    (outpoint, content.to_string())
}

/// Build a JSON `p2pfiat-rpc-res` reply for a parsed `DisputeRpcRequest` (stateless helper).
pub fn build_dispute_rpc_reply(
    oracle_sk: &SecretKey,
    rpc: &DisputeRpcRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
) -> String {
    let reply =
        match evaluate_and_sign_dispute(oracle_sk, &rpc.params, live_spot_price, min_fee_sats, now)
        {
            Ok(res) => DisputeRpcResponse {
                msg_type: "p2pfiat-rpc-res".into(),
                req_id: rpc.req_id.clone(),
                ok: true,
                result: Some(res),
                error: None,
            },
            Err(e) => DisputeRpcResponse {
                msg_type: "p2pfiat-rpc-res".into(),
                req_id: rpc.req_id.clone(),
                ok: false,
                result: None,
                error: Some(format!("{e:#}")),
            },
        };
    serde_json::to_string(&reply).unwrap_or_default()
}

/// The `p2pfiat-rpc-res` reply enforced by the persistent single-sign-per-VTXO lock.
pub fn dispute_rpc_reply_locked(
    oracle_sk: &SecretKey,
    rpc: &DisputeRpcRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
    storage: &crate::storage::FileStorage,
) -> DisputeRpcResponse {
    match evaluate_and_sign_dispute_locked(
        oracle_sk,
        &rpc.params,
        live_spot_price,
        min_fee_sats,
        now,
        storage,
    ) {
        Ok(res) => DisputeRpcResponse {
            msg_type: "p2pfiat-rpc-res".into(),
            req_id: rpc.req_id.clone(),
            ok: true,
            result: Some(res),
            error: None,
        },
        Err(e) => DisputeRpcResponse {
            msg_type: "p2pfiat-rpc-res".into(),
            req_id: rpc.req_id.clone(),
            ok: false,
            result: None,
            error: Some(format!("{e:#}")),
        },
    }
}

/// The same as JSON.
pub fn build_dispute_rpc_reply_locked(
    oracle_sk: &SecretKey,
    rpc: &DisputeRpcRequest,
    live_spot_price: f64,
    min_fee_sats: u64,
    now: u64,
    storage: &crate::storage::FileStorage,
) -> String {
    let reply =
        dispute_rpc_reply_locked(oracle_sk, rpc, live_spot_price, min_fee_sats, now, storage);
    serde_json::to_string(&reply).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kormir::bitcoin::absolute::LockTime;
    use kormir::bitcoin::consensus::serialize;
    use kormir::bitcoin::transaction::Version;
    use kormir::bitcoin::{Sequence, TxIn, Txid, Witness};

    /// Just after the dispute_timestamp of the test requests.
    const NOW: u64 = 1_795_000_000 + 5 * 86_400 + 10;

    fn oracle_sk() -> SecretKey {
        SecretKey::from_slice(&[0x22; 32]).unwrap()
    }
    fn user_sk() -> SecretKey {
        SecretKey::from_slice(&[0x33; 32]).unwrap()
    }
    fn lp_sk() -> SecretKey {
        SecretKey::from_slice(&[0x44; 32]).unwrap()
    }

    fn p2tr_script(fill: u8) -> ScriptBuf {
        let mut bytes = vec![0x51, 0x20];
        bytes.extend_from_slice(&[fill; 32]);
        ScriptBuf::from_bytes(bytes)
    }

    fn sign_manifest(req: &mut DisputeRequest) {
        let secp = Secp256k1::new();
        let u_kp = Keypair::from_secret_key(&secp, &user_sk());
        let l_kp = Keypair::from_secret_key(&secp, &lp_sk());
        req.user_pubkey_hex = hex::encode(u_kp.x_only_public_key().0.serialize());
        req.lp_pubkey_hex = hex::encode(l_kp.x_only_public_key().0.serialize());
        let msg = Message::from_digest(compute_manifest_hash(req));
        req.user_manifest_sig_hex =
            hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &u_kp).as_ref());
        req.lp_manifest_sig_hex = hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &l_kp).as_ref());
    }

    fn build_valid_req(side: &str, funding: f64, live_spot: f64, bounty: u64) -> DisputeRequest {
        let outpoint = OutPoint::new(Txid::all_zeros(), 0);
        let mut req = DisputeRequest {
            contract_id: "pos-demo-1".into(),
            vtxo_outpoint: outpoint.to_string(),
            currency: "USD".into(),
            side: side.into(),
            total_collateral_sats: 333_334,
            notional_fiat: 100.0,
            opened_at: 1_795_000_000,
            dispute_timestamp: 1_795_000_000 + 5 * 86_400,
            funding_rate_bps_per_day: funding,
            bounty_sats: bounty,
            miner_fee_sats: 350,
            fee_paid_sats: 150,
            user_pubkey_hex: String::new(),
            lp_pubkey_hex: String::new(),
            user_manifest_sig_hex: String::new(),
            lp_manifest_sig_hex: String::new(),
            raw_tx_hex: String::new(),
            vtxo_pk_script_hex: hex::encode(p2tr_script(0xaa).as_bytes()),
            dispute_script_hex: hex::encode([0x51u8]),
            user_payout_script_hex: hex::encode(p2tr_script(0x11).as_bytes()),
            lp_payout_script_hex: hex::encode(p2tr_script(0x22).as_bytes()),
            sighash_hex: None,
            manifest_version: 1,
            dispute_leaf_hashes_hex: Vec::new(),
            ends_at: 0,
            user_exit_sig_hex: None,
            party_sig_hex: None,
            user_ark_script_hex: String::new(),
            lp_ark_script_hex: String::new(),
            ark_server_pubkey_hex: String::new(),
            dispute_mode: String::new(),
            raw_ck_tx_hex: String::new(),
            checkpoint_tapscript_hex: String::new(),
            party_ark_sig_hex: None,
            party_ck_sig_hex: None,
            ark_sighash_hex: None,
            ck_sighash_hex: None,
            ark_stage: String::new(),
            final_ark_tx_b64: String::new(),
            slot_interval_secs: 0,
            oracle_quorum_threshold: 0,
            oracle_pubkeys_hex: Vec::new(),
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
        sign_manifest(&mut req);
        let (u_sats, l_sats, _) = compute_dispute_payouts(&req, live_spot).unwrap();
        let mut outputs = vec![
            TxOut {
                value: Amount::from_sat(u_sats),
                script_pubkey: p2tr_script(0x11),
            },
            TxOut {
                value: Amount::from_sat(l_sats),
                script_pubkey: p2tr_script(0x22),
            },
        ];
        if bounty > 0 {
            outputs.push(TxOut {
                value: Amount::from_sat(bounty),
                script_pubkey: p2tr_script(0x33),
            });
        }
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus((1 << 22) | 4),
                witness: Witness::new(),
            }],
            output: outputs,
        };
        req.raw_tx_hex = hex::encode(serialize(&tx));
        req
    }

    #[test]
    fn signs_mid_term_anytime_exit_with_verified_manifest_and_bip342_sighash() {
        let sk = oracle_sk();
        let req = build_valid_req("short", 3.0, 72_000.0, 600);
        let res = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap();
        let user_usd = (res.user_payout_sats as f64 / 1e8) * 72_000.0;
        assert!((user_usd - 100.15).abs() < 0.05, "got {user_usd}");
        assert_eq!(res.signature_hex.len(), 128);
        assert_eq!(res.sighash_hex.len(), 64);
    }

    #[test]
    fn early_liquidation_pays_full_pool_to_stable() {
        let sk = oracle_sk();
        let req = build_valid_req("short", 3.0, 27_000.0, 600);
        let res = evaluate_and_sign_dispute(&sk, &req, 27_000.0, 100, NOW).unwrap();
        assert_eq!(res.user_payout_sats, 333_334 - 600 - 350 - DUST_SATS);
        assert_eq!(res.lp_payout_sats, DUST_SATS);
    }

    #[test]
    fn supports_2x_long_side() {
        let sk = oracle_sk();
        let req = build_valid_req("long", -3.0, 72_000.0, 600);
        let res = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap();
        let user_usd = (res.user_payout_sats as f64 / 1e8) * 72_000.0;
        assert!(user_usd > 138.5 && user_usd < 140.5, "got {user_usd}");
    }

    #[test]
    fn rejects_underpaid_dispute_fee() {
        let sk = oracle_sk();
        let mut req = build_valid_req("short", 3.0, 72_000.0, 600);
        req.fee_paid_sats = 25;
        assert!(evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).is_err());
    }

    #[test]
    fn rejects_tampered_output_theft_attempt() {
        let sk = oracle_sk();
        let req = build_valid_req("short", 3.0, 40_000.0, 600);
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("payout mismatch"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn rejects_tampered_sighash_claim() {
        let sk = oracle_sk();
        let mut req = build_valid_req("short", 3.0, 72_000.0, 600);
        req.sighash_hex = Some("ff".repeat(32));
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("sighash mismatch"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn accepts_volatile_spot_within_1pct_band_and_rejects_outside() {
        let sk = oracle_sk();
        let req_ok = build_valid_req("short", 3.0, 71_600.0, 600);
        assert!(evaluate_and_sign_dispute(&sk, &req_ok, 72_000.0, 100, NOW).is_ok());

        let req_bad = build_valid_req("short", 3.0, 70_000.0, 600);
        assert!(evaluate_and_sign_dispute(&sk, &req_bad, 72_000.0, 100, NOW).is_err());
    }

    #[test]
    fn rejects_spoofed_payout_address_attack() {
        let sk = oracle_sk();
        let mut req = build_valid_req("short", 3.0, 72_000.0, 600);
        // Attacker swaps lp_payout_script_hex to their own script without LP's signature
        req.lp_payout_script_hex = hex::encode(p2tr_script(0x99).as_bytes());
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("manifest_sig verification failed"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn rejects_forged_notional_in_manifest() {
        let sk = oracle_sk();
        let mut req = build_valid_req("short", 3.0, 72_000.0, 600);
        // Attacker claims $200 notional instead of the signed $100
        req.notional_fiat = 200.0;
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("manifest_sig verification failed"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn rejects_excessive_miner_fee_burn() {
        let sk = oracle_sk();
        let mut req = build_valid_req("short", 3.0, 72_000.0, 600);
        req.miner_fee_sats = MAX_MINER_FEE_SATS + 1;
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum allowed"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn enforces_single_sign_per_vtxo_outpoint_lock() {
        let sk = oracle_sk();
        let dir =
            std::env::temp_dir().join(format!("nostracle-dispute-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("events.json");
        let storage = crate::storage::FileStorage::open(&db_path).unwrap();

        // 1. Forged manifest request must NOT lock the vtxo_outpoint
        let mut forged = build_valid_req("short", 3.0, 72_000.0, 600);
        forged.notional_fiat = 999.0;
        assert!(
            evaluate_and_sign_dispute_locked(&sk, &forged, 72_000.0, 100, NOW, &storage).is_err()
        );
        assert!(storage.get_dispute_lock(&forged.vtxo_outpoint).is_none());

        // 2. First valid dispute at $72,000 succeeds and locks the vtxo_outpoint
        let req1 = build_valid_req("short", 3.0, 72_000.0, 600);
        let res1 =
            evaluate_and_sign_dispute_locked(&sk, &req1, 72_000.0, 100, NOW, &storage).unwrap();

        // 3. Exact same sighash retry (e.g. Nostr relay redelivery) returns cached signature idempotently
        let res_retry =
            evaluate_and_sign_dispute_locked(&sk, &req1, 60_000.0, 100, NOW, &storage).unwrap();
        assert_eq!(res_retry.signature_hex, res1.signature_hex);
        assert_eq!(res_retry.sighash_hex, res1.sighash_hex);

        // 4. Second dispute for the SAME vtxo_outpoint at a different price ($60,000) is REJECTED
        let req2 = build_valid_req("short", 3.0, 60_000.0, 600);
        let err =
            evaluate_and_sign_dispute_locked(&sk, &req2, 60_000.0, 100, NOW, &storage).unwrap_err();
        assert!(
            err.to_string()
                .contains("single-sign lock prevents cherry-picking"),
            "unexpected err: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- manifest v2: any committed k-of-n subset leaf ----

    fn xonly_of(sk: &SecretKey) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, sk).x_only_public_key().0
    }

    /// 5 oracles; `oracle_sk()` (0x22) is oracle #3.
    fn quorum_keys() -> Vec<XOnlyPublicKey> {
        [0x55u8, 0x66, 0x22, 0x77, 0x88]
            .iter()
            .map(|b| xonly_of(&SecretKey::from_slice(&[*b; 32]).unwrap()))
            .collect()
    }

    /// arkd `CSVMultisigTapscript` shape: `<csv> CSV DROP <pk_1> CHECKSIGVERIFY ... <pk_k> CHECKSIG`.
    fn csv_multisig_leaf(keys: &[XOnlyPublicKey]) -> ScriptBuf {
        use kormir::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP};
        let mut b = kormir::bitcoin::script::Builder::new()
            .push_int((1 << 22) | 4)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP);
        for (i, k) in keys.iter().enumerate() {
            b = b.push_slice(k.serialize());
            b = b.push_opcode(if i + 1 == keys.len() {
                OP_CHECKSIG
            } else {
                OP_CHECKSIGVERIFY
            });
        }
        b.into_script()
    }

    /// All 3-of-5 subset leaves, in combination order (the primary leaf is #1,#2,#3).
    fn three_of_five_leaves() -> Vec<ScriptBuf> {
        let ks = quorum_keys();
        let mut out = Vec::new();
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    out.push(csv_multisig_leaf(&[ks[a], ks[b], ks[c]]));
                }
            }
        }
        out
    }

    fn leaf_hash_hex(script: &ScriptBuf) -> String {
        TapLeafHash::from_script(script, LeafVersion::TapScript).to_string()
    }

    /// Valid v2 request spending `spent` (one of the committed leaves).
    fn build_v2_req(live_spot: f64, spent: &ScriptBuf) -> DisputeRequest {
        let mut req = build_valid_req("short", 3.0, live_spot, 600);
        req.manifest_version = 2;
        req.dispute_leaf_hashes_hex = three_of_five_leaves().iter().map(leaf_hash_hex).collect();
        // committed order must not matter
        req.dispute_leaf_hashes_hex.reverse();
        req.dispute_script_hex = hex::encode(spent.as_bytes());
        sign_manifest(&mut req);
        req
    }

    fn leaf_of(idx: [usize; 3]) -> ScriptBuf {
        let ks = quorum_keys();
        csv_multisig_leaf(&[ks[idx[0]], ks[idx[1]], ks[idx[2]]])
    }

    #[test]
    fn v2_signs_non_primary_committed_leaf_with_own_key() {
        // Oracles #1, #3, #5 (oracle #2 offline): not the primary leaf.
        let spent = leaf_of([0, 2, 4]);
        let req = build_v2_req(72_000.0, &spent);
        let res = evaluate_and_sign_dispute(&oracle_sk(), &req, 72_000.0, 100, NOW).unwrap();
        assert_eq!(res.leaf_hash_hex, leaf_hash_hex(&spent));
        let tx = parse_dispute_tx(&req).unwrap();
        assert_eq!(res.txid_hex, tx.compute_txid().to_string());
        let sh = dispute_sighash(
            &req,
            &tx,
            TapLeafHash::from_script(&spent, LeafVersion::TapScript),
        )
        .unwrap();
        assert_eq!(res.sighash_hex, hex::encode(sh));
    }

    #[test]
    fn v2_rejects_uncommitted_leaf() {
        // A 2-key leaf with the oracle's key, not among the committed 3-of-5 leaves
        let ks = quorum_keys();
        let rogue = csv_multisig_leaf(&[ks[2], ks[4]]);
        let mut req = build_v2_req(72_000.0, &leaf_of([0, 2, 4]));
        req.dispute_script_hex = hex::encode(rogue.as_bytes());
        sign_manifest(&mut req); // even with both parties re-signing, the leaf is not committed
        let err = evaluate_and_sign_dispute(&oracle_sk(), &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string()
                .contains("not one of the manifest's committed"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn v2_rejects_committed_leaf_without_own_key() {
        let req = build_v2_req(72_000.0, &leaf_of([0, 1, 3])); // #1,#2,#4: no oracle #3
        let err = evaluate_and_sign_dispute(&oracle_sk(), &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string()
                .contains("does not contain this oracle's key"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn v2_rejects_tampered_leaf_list_and_version_switch() {
        let ks = quorum_keys();
        let rogue = csv_multisig_leaf(&[ks[2], ks[4]]);

        // A party adds a leaf to the committed list without the counterparty re-signing
        let mut added = build_v2_req(72_000.0, &leaf_of([0, 2, 4]));
        added.dispute_leaf_hashes_hex.push(leaf_hash_hex(&rogue));
        added.dispute_script_hex = hex::encode(rogue.as_bytes());
        let err = evaluate_and_sign_dispute(&oracle_sk(), &added, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("manifest_sig verification failed"),
            "unexpected err: {err}"
        );

        // A v1 manifest presented as v2 (or the reverse) does not verify
        let mut switched = build_valid_req("short", 3.0, 72_000.0, 600);
        switched.manifest_version = 2;
        switched.dispute_leaf_hashes_hex = vec![leaf_hash_hex(&leaf_of([0, 2, 4]))];
        let err =
            evaluate_and_sign_dispute(&oracle_sk(), &switched, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("manifest_sig verification failed"),
            "unexpected err: {err}"
        );

        let mut unknown = build_v2_req(72_000.0, &leaf_of([0, 2, 4]));
        unknown.manifest_version = 10;
        let err =
            evaluate_and_sign_dispute(&oracle_sk(), &unknown, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("unsupported manifest_version"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn v2_rejects_malformed_or_duplicate_leaf_hashes() {
        let spent = leaf_of([0, 2, 4]);
        let mut dup = build_v2_req(72_000.0, &spent);
        dup.dispute_leaf_hashes_hex.push(leaf_hash_hex(&spent));
        sign_manifest(&mut dup);
        let err = evaluate_and_sign_dispute(&oracle_sk(), &dup, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("duplicate committed"),
            "unexpected err: {err}"
        );

        let mut bad = build_v2_req(72_000.0, &spent);
        bad.dispute_leaf_hashes_hex.push("zz".repeat(32));
        sign_manifest(&mut bad);
        let err = evaluate_and_sign_dispute(&oracle_sk(), &bad, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid committed dispute leaf hash"),
            "unexpected err: {err}"
        );
    }

    fn temp_storage(tag: &str) -> (std::path::PathBuf, crate::storage::FileStorage) {
        let dir = std::env::temp_dir().join(format!("nostracle-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = crate::storage::FileStorage::open(dir.join("events.json")).unwrap();
        (dir, storage)
    }

    #[test]
    fn v2_lock_binds_tx_not_leaf() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("v2-lock");

        // 1. Round 1: the primary-style request for leaf #1,#2,#3 locks the tx at $72,000
        let leaf_a = leaf_of([0, 1, 2]);
        let req_a = build_v2_req(72_000.0, &leaf_a);
        let res_a =
            evaluate_and_sign_dispute_locked(&sk, &req_a, 72_000.0, 100, NOW, &storage).unwrap();
        assert_eq!(
            storage
                .get_dispute_lock(&req_a.vtxo_outpoint)
                .unwrap()
                .txid_hex,
            res_a.txid_hex
        );

        // 2. Round 2: same tx, different committed leaf (#1,#3,#5), live price has moved 10%:
        //    signed without re-pricing, for the new leaf's sighash
        let leaf_b = leaf_of([0, 2, 4]);
        let mut req_b = build_v2_req(72_000.0, &leaf_b);
        req_b.raw_tx_hex = req_a.raw_tx_hex.clone();
        let res_b =
            evaluate_and_sign_dispute_locked(&sk, &req_b, 64_800.0, 100, NOW, &storage).unwrap();
        assert_eq!(res_b.txid_hex, res_a.txid_hex);
        assert_ne!(res_b.sighash_hex, res_a.sighash_hex);
        assert_eq!(res_b.leaf_hash_hex, leaf_hash_hex(&leaf_b));
        assert_eq!(res_b.user_payout_sats, res_a.user_payout_sats);

        // 3. Retry of round 1 is idempotent
        let res_a2 =
            evaluate_and_sign_dispute_locked(&sk, &req_a, 50_000.0, 100, NOW, &storage).unwrap();
        assert_eq!(res_a2.signature_hex, res_a.signature_hex);

        // 4. A different tx (re-priced at $60,000) on any leaf is still refused
        let req_c = build_v2_req(60_000.0, &leaf_b);
        let err = evaluate_and_sign_dispute_locked(&sk, &req_c, 60_000.0, 100, NOW, &storage)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("single-sign lock prevents cherry-picking"),
            "unexpected err: {err}"
        );

        // 5. Same tx but an uncommitted / foreign leaf is still refused under the lock
        let mut req_d = build_v2_req(72_000.0, &leaf_of([0, 1, 3]));
        req_d.raw_tx_hex = req_a.raw_tx_hex.clone();
        let err = evaluate_and_sign_dispute_locked(&sk, &req_d, 72_000.0, 100, NOW, &storage)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not contain this oracle's key"),
            "unexpected err: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_v2_lock_without_txid_falls_back_to_sighash() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("legacy-lock");
        let req = build_valid_req("short", 3.0, 72_000.0, 600);
        let mut resp = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap();
        resp.txid_hex.clear(); // as recorded by a nostracle before this change
        resp.leaf_hash_hex.clear();
        storage
            .record_dispute_lock(&req.vtxo_outpoint, resp.clone())
            .unwrap();

        let retry =
            evaluate_and_sign_dispute_locked(&sk, &req, 60_000.0, 100, NOW, &storage).unwrap();
        assert_eq!(retry.signature_hex, resp.signature_hex);

        let other = build_valid_req("short", 3.0, 60_000.0, 600);
        let err = evaluate_and_sign_dispute_locked(&sk, &other, 60_000.0, 100, NOW, &storage)
            .unwrap_err();
        assert!(
            err.to_string().contains("(pre-v2 lock)"),
            "unexpected err: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_record_without_new_fields_still_deserializes() {
        let old = r#"{"contract_id":"c","oracle_pubkey_hex":"aa","currency":"USD","live_spot_price":1.0,
            "user_payout_sats":1,"lp_payout_sats":1,"bounty_sats":0,"accrued_fiat":0.0,
            "sighash_hex":"bb","signature_hex":"cc"}"#;
        let r: DisputeResponse = serde_json::from_str(old).unwrap();
        assert!(r.txid_hex.is_empty() && r.leaf_hash_hex.is_empty());
        let q: DisputeRequest = serde_json::from_str(
            &serde_json::to_string(&build_valid_req("short", 3.0, 72_000.0, 0))
                .unwrap()
                .replace(",\"manifest_version\":1", "")
                .replace(",\"dispute_leaf_hashes_hex\":[]", ""),
        )
        .unwrap();
        assert_eq!(q.manifest_version, 1);
    }

    /// Cross-language vector shared with p2pFiat `mvp/test/dispute-manifest-v2.test.mjs`
    /// and `watchtower/src/dispute.rs`: all three must hash a v2 manifest identically.
    #[test]
    fn manifest_v2_hash_matches_cross_language_vector() {
        let mut req = build_valid_req("short", 3.0, 72_000.0, 0);
        req.contract_id = "pos-vector-1".into();
        req.vtxo_outpoint = format!("{}:0", "aa".repeat(32));
        req.currency = "USD".into();
        req.total_collateral_sats = 333_334;
        req.notional_fiat = 100.0;
        req.opened_at = 1_795_000_000;
        req.funding_rate_bps_per_day = 3.0;
        req.user_pubkey_hex = "11".repeat(32);
        req.lp_pubkey_hex = "22".repeat(32);
        req.vtxo_pk_script_hex = format!("5120{}", "33".repeat(32));
        req.dispute_script_hex = "51".into();
        req.user_payout_script_hex = format!("5120{}", "44".repeat(32));
        req.lp_payout_script_hex = format!("5120{}", "55".repeat(32));
        req.manifest_version = 2;
        req.dispute_leaf_hashes_hex = vec!["bb".repeat(32), "aa".repeat(32), "CC".repeat(32)];
        assert_eq!(
            hex::encode(compute_manifest_hash(&req)),
            "362770732e8595c4c6c159e5aa17b142188bbd8e1ed09f7fde9547b801005116"
        );
    }

    /// The same signed contract with another dispute time, paid out accordingly.
    fn at_time(mut req: DisputeRequest, ts: u64, spot: f64) -> DisputeRequest {
        req.dispute_timestamp = ts;
        let (user, lp, _) = compute_dispute_payouts(&req, spot).unwrap();
        let mut tx = parse_dispute_tx(&req).unwrap();
        tx.output[0].value = Amount::from_sat(user);
        tx.output[1].value = Amount::from_sat(lp);
        req.raw_tx_hex = hex::encode(serialize(&tx));
        req
    }

    #[test]
    fn rejects_dispute_times_that_are_not_about_now() {
        let sk = oracle_sk();
        let sign = |req: &DisputeRequest| evaluate_and_sign_dispute(&sk, req, 60_000.0, 0, NOW);
        for (side, funding) in [("short", 3.0), ("long", -3.0)] {
            let base = build_valid_req(side, funding, 60_000.0, 0);
            // 100 years of funding would hand the whole pool to one side
            let req = at_time(base.clone(), NOW + 36_500 * 86_400, 60_000.0);
            let err = sign(&req).unwrap_err();
            assert!(
                err.to_string().contains("in the future"),
                "unexpected err: {err}"
            );
            let req = at_time(base.clone(), NOW + MAX_FUTURE_SECS + 1, 60_000.0);
            assert!(sign(&req).is_err());
            let req = at_time(base.clone(), NOW + MAX_FUTURE_SECS, 60_000.0);
            assert!(sign(&req).is_ok(), "clock skew is fine");
            // backdating would skip funding; retries of an earlier attempt still work
            let req = at_time(base.clone(), NOW - MAX_AGE_SECS, 60_000.0);
            assert!(sign(&req).is_ok());
            let req = at_time(base.clone(), NOW - MAX_AGE_SECS - 1, 60_000.0);
            let err = sign(&req).unwrap_err();
            assert!(err.to_string().contains("too old"), "unexpected err: {err}");
        }
        // long after any term is fine, as long as the time is right
        let late = 1_795_000_000 + 400 * 86_400;
        let req = at_time(build_valid_req("short", 3.0, 60_000.0, 0), late, 60_000.0);
        assert!(evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, late + 5).is_ok());
    }

    #[test]
    fn a_locked_tx_can_still_be_completed_later() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("late-retry");
        let req = build_valid_req("short", 3.0, 72_000.0, 600);
        let res =
            evaluate_and_sign_dispute_locked(&sk, &req, 72_000.0, 100, NOW, &storage).unwrap();
        let later = NOW + 30 * 86_400;
        let again =
            evaluate_and_sign_dispute_locked(&sk, &req, 50_000.0, 100, later, &storage).unwrap();
        assert_eq!(again.signature_hex, res.signature_hex);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_bounty_cap_follows_the_pool() {
        // small pools: 1% with a minimum of 1,000 sats, or 5% when that is more
        assert_eq!(max_bounty_sats(4_000), 1_000);
        assert_eq!(max_bounty_sats(100_000), 5_000);
        assert_eq!(max_bounty_sats(333_334), 16_666);
        // the floor of D9 (29,700 sats at 20 sat/vB) fits from a pool of 594,000 sats
        assert!(max_bounty_sats(594_000) >= 29_700);
        assert_eq!(max_bounty_sats(600_000), 30_000);
        // large pools: 1% with no upper cap any more
        assert_eq!(max_bounty_sats(2_000_000), 30_000);
        assert_eq!(max_bounty_sats(50_000_000), 500_000);
    }

    #[test]
    fn only_valid_requests_for_an_unsigned_coin_need_a_lookup() {
        let (path, storage) = temp_storage("first-signature");
        let spot = 70_000.0;
        let req = build_valid_req("short", 3.0, spot, 600);
        assert!(is_first_signature(&oracle_sk(), &req, NOW, &storage).unwrap());
        let mut forged = req.clone();
        forged.notional_fiat += 1.0;
        assert!(is_first_signature(&oracle_sk(), &forged, NOW, &storage).is_err());
        let res =
            evaluate_and_sign_dispute_locked(&oracle_sk(), &req, spot, 100, NOW, &storage).unwrap();
        assert!(!is_first_signature(&oracle_sk(), &req, NOW, &storage).unwrap());

        // the record alone is enough to check the signature
        let (outpoint, content) = signature_record(&req, &res);
        assert_eq!(outpoint, req.vtxo_outpoint);
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        let tx: Transaction =
            deserialize(&hex::decode(v["raw_tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(v["txid_hex"], tx.compute_txid().to_string());
        let sig =
            SchnorrSig::from_slice(&hex::decode(v["signature_hex"].as_str().unwrap()).unwrap())
                .unwrap();
        let script =
            ScriptBuf::from_bytes(hex::decode(v["dispute_script_hex"].as_str().unwrap()).unwrap());
        let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let msg = Message::from_digest(dispute_sighash(&req, &tx, leaf).unwrap());
        Secp256k1::verification_only()
            .verify_schnorr(&sig, &msg, &oracle_xonly(&oracle_sk()))
            .unwrap();
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn rejects_excessive_bounty() {
        let sk = oracle_sk();
        // far above both 1% and the floor of D9
        let req = build_valid_req("short", 3.0, 72_000.0, 332_000);
        let err = evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).unwrap_err();
        assert!(
            err.to_string().contains("bounty_sats"),
            "unexpected err: {err}"
        );
        let req = build_valid_req("short", 3.0, 72_000.0, max_bounty_sats(333_334) + 1);
        assert!(evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).is_err());
        let req = build_valid_req("short", 3.0, 72_000.0, max_bounty_sats(333_334));
        assert!(evaluate_and_sign_dispute(&sk, &req, 72_000.0, 100, NOW).is_ok());
    }

    #[test]
    fn lock_ignores_how_the_outpoint_is_written() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("outpoint-spelling");
        let mut req1 = build_valid_req("short", 3.0, 72_000.0, 600);
        let mut req2 = build_valid_req("short", 3.0, 60_000.0, 600);
        // an outpoint with letters, so that upper case is a different spelling
        let outpoint = format!("{}:0", "ab".repeat(32));
        for r in [&mut req1, &mut req2] {
            let mut tx = parse_dispute_tx(r).unwrap();
            tx.input[0].previous_output = OutPoint::from_str(&outpoint).unwrap();
            r.raw_tx_hex = hex::encode(serialize(&tx));
            r.vtxo_outpoint = outpoint.clone();
            sign_manifest(r);
        }
        evaluate_and_sign_dispute_locked(&sk, &req1, 72_000.0, 100, NOW, &storage).unwrap();
        for spelling in [
            format!(" {outpoint}"),
            format!("{outpoint} "),
            outpoint.to_uppercase(),
        ] {
            req2.vtxo_outpoint = spelling.clone();
            let res = evaluate_and_sign_dispute_locked(&sk, &req2, 60_000.0, 100, NOW, &storage);
            assert!(res.is_err(), "signed a second tx for {spelling:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A v3 request whose term ends at `ends_at`, dated and paid out at `ts`.
    fn build_v3_req(side: &str, funding: f64, ends_at: u64, ts: u64, spot: f64) -> DisputeRequest {
        let mut req = build_valid_req(side, funding, spot, 0);
        let script = kormir::bitcoin::script::Builder::new()
            .push_x_only_key(&oracle_xonly(&oracle_sk()))
            .push_opcode(kormir::bitcoin::opcodes::all::OP_CHECKSIG)
            .into_script();
        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        req.dispute_script_hex = hex::encode(script.as_bytes());
        req.manifest_version = 3;
        req.dispute_leaf_hashes_hex = vec![leaf_hash.to_string()];
        req.ends_at = ends_at;
        sign_manifest(&mut req);
        at_time(req, ts, spot)
    }

    fn consent(req: &DisputeRequest, sk: &SecretKey) -> Option<String> {
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, sk);
        let msg = Message::from_digest(exit_consent_hash(req));
        Some(hex::encode(
            secp.sign_schnorr_no_aux_rand(&msg, &kp).as_ref(),
        ))
    }

    #[test]
    fn v3_before_the_end_only_the_user_may_force_an_exit() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("v3-end");
        let end = NOW + 3_600;
        let req = build_v3_req("short", 3.0, end, NOW, 60_000.0);
        let err =
            evaluate_and_sign_dispute_locked(&sk, &req, 60_000.0, 0, NOW, &storage).unwrap_err();
        assert!(
            err.to_string().contains("only the user may force an exit"),
            "unexpected err: {err}"
        );
        assert!(
            storage.get_dispute_lock(&req.vtxo_outpoint).is_none(),
            "a refusal locks nothing"
        );

        // the LP's signature is not the user's; consent for another coin is none for this one;
        // and the user's manifest signature, which the LP has, is no consent either
        let mut other = req.clone();
        other.vtxo_outpoint = format!("{}:0", "ab".repeat(32));
        for sig in [
            consent(&req, &lp_sk()),
            consent(&other, &user_sk()),
            Some(req.user_manifest_sig_hex.clone()),
        ] {
            let mut forged = req.clone();
            forged.user_exit_sig_hex = sig;
            assert!(evaluate_and_sign_dispute(&sk, &forged, 60_000.0, 0, NOW).is_err());
        }

        let mut own = req.clone();
        own.user_exit_sig_hex = consent(&req, &user_sk());
        assert!(evaluate_and_sign_dispute(&sk, &own, 60_000.0, 0, NOW).is_ok());

        // a request dated after the end does not help while the oracle's clock is before it
        let early = build_v3_req("short", 3.0, NOW + 200, NOW + 250, 60_000.0);
        assert!(evaluate_and_sign_dispute(&sk, &early, 60_000.0, 0, NOW).is_err());
        // from the end on, anyone may
        let late = build_v3_req("short", 3.0, end, end, 60_000.0);
        assert!(evaluate_and_sign_dispute(&sk, &late, 60_000.0, 0, end).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v3_consent_is_also_needed_to_complete_a_locked_tx() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("v3-lock");
        let mut own = build_v3_req("short", 3.0, NOW + 3_600, NOW, 60_000.0);
        own.user_exit_sig_hex = consent(&own, &user_sk());
        assert!(evaluate_and_sign_dispute_locked(&sk, &own, 60_000.0, 0, NOW, &storage).is_ok());
        own.user_exit_sig_hex = None;
        assert!(evaluate_and_sign_dispute_locked(&sk, &own, 60_000.0, 0, NOW, &storage).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v3_funding_stops_at_the_end_of_the_term() {
        for (side, funding) in [("short", 3.0), ("short", -3.0), ("long", -3.0)] {
            let end = 1_795_000_000 + 86_400;
            let at_end = build_v3_req(side, funding, end, end, 60_000.0);
            let later = build_v3_req(side, funding, end, end + 30 * 86_400, 60_000.0);
            let a = compute_dispute_payouts(&at_end, 60_000.0).unwrap();
            let b = compute_dispute_payouts(&later, 60_000.0).unwrap();
            assert_eq!(a, b, "{side} {funding}");
            assert!((a.2 - 100.0 * funding / 10_000.0).abs() < 1e-9);
            // v2 keeps accruing
            let mut v2 = later.clone();
            v2.manifest_version = 2;
            assert_ne!(compute_dispute_payouts(&v2, 60_000.0).unwrap(), b);
        }
    }

    #[test]
    fn v3_end_is_covered_by_both_signatures() {
        let sk = oracle_sk();
        let mut req = build_v3_req("short", 3.0, NOW + 86_400, NOW, 60_000.0);
        req.ends_at = NOW - 10;
        let err = evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).unwrap_err();
        assert!(
            err.to_string().contains("manifest_sig verification failed"),
            "unexpected err: {err}"
        );
        // nor can a v3 contract be passed off as v2
        let mut req = build_v3_req("short", 3.0, NOW + 86_400, NOW, 60_000.0);
        req.manifest_version = 2;
        assert!(evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).is_err());
    }

    /// Cross-language vector shared with p2pFiat (`dispute-manifest-v3.test.mjs`, watchtower).
    #[test]
    fn manifest_v3_hash_matches_cross_language_vector() {
        let mut req = build_valid_req("short", 3.0, 72_000.0, 0);
        req.contract_id = "pos-vector-1".into();
        req.vtxo_outpoint = format!("{}:0", "aa".repeat(32));
        req.user_pubkey_hex = "11".repeat(32);
        req.lp_pubkey_hex = "22".repeat(32);
        req.vtxo_pk_script_hex = format!("5120{}", "33".repeat(32));
        req.user_payout_script_hex = format!("5120{}", "44".repeat(32));
        req.lp_payout_script_hex = format!("5120{}", "55".repeat(32));
        req.manifest_version = 3;
        req.dispute_leaf_hashes_hex = vec!["bb".repeat(32), "aa".repeat(32), "CC".repeat(32)];
        req.ends_at = 1_795_086_400;
        assert_eq!(
            hex::encode(compute_manifest_hash(&req)),
            "6078b3619c7b26760c3d6b545af5d9d3586c8d1624d7402674d72f4e0cf6e281"
        );
        assert_eq!(
            hex::encode(exit_consent_hash(&req)),
            "587b9526d5c8b5642ea7784594565b74ce12a793747771d0e956c722af8941a9"
        );
    }

    // ---- manifest v4: a party and k oracles, never the oracles alone ----

    fn party_leaf(party: &SecretKey, idx: [usize; 2]) -> ScriptBuf {
        let ks = quorum_keys();
        csv_multisig_leaf(&[xonly_of(party), ks[idx[0]], ks[idx[1]]])
    }

    fn sign_as(req: &mut DisputeRequest, sk: &SecretKey) {
        let tx = parse_dispute_tx(req).unwrap();
        let leaf = TapLeafHash::from_script(&dispute_script(req).unwrap(), LeafVersion::TapScript);
        let msg = Message::from_digest(dispute_sighash(req, &tx, leaf).unwrap());
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, sk);
        req.party_sig_hex = Some(hex::encode(
            secp.sign_schnorr_no_aux_rand(&msg, &kp).as_ref(),
        ));
    }

    /// A v4 request through the leaf of `party` with this oracle (#3) and oracle #1.
    fn build_v4_req(party: &SecretKey, ends_at: u64, ts: u64, spot: f64) -> DisputeRequest {
        let mut req = build_valid_req("short", 3.0, spot, 0);
        req.manifest_version = 4;
        req.dispute_leaf_hashes_hex = [user_sk(), lp_sk()]
            .iter()
            .flat_map(|p| [[0, 2], [1, 2]].map(|i| leaf_hash_hex(&party_leaf(p, i))))
            .collect();
        req.ends_at = ends_at;
        sign_manifest(&mut req);
        let mut req = at_time(req, ts, spot);
        req.dispute_script_hex = hex::encode(party_leaf(party, [0, 2]).as_bytes());
        sign_as(&mut req, party);
        req
    }

    #[test]
    fn v4_needs_the_signature_of_the_party_in_the_leaf() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("v4-party");
        let end = NOW + 3_600;
        let good = build_v4_req(&user_sk(), end, NOW, 60_000.0);
        let refused = |req: &DisputeRequest, why: &str| {
            let e =
                evaluate_and_sign_dispute_locked(&sk, req, 60_000.0, 0, NOW, &storage).unwrap_err();
            assert!(format!("{e:#}").contains(why), "{e:#}");
            let e = is_first_signature(&sk, req, NOW, &storage).unwrap_err();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        };
        let mut req = good.clone();
        req.party_sig_hex = None;
        refused(&req, "party_sig_hex is missing");
        // what everyone has seen of the user is no signature on this transaction
        req.party_sig_hex = Some(good.user_manifest_sig_hex.clone());
        refused(&req, "party_sig verification failed");
        sign_as(&mut req, &lp_sk());
        refused(&req, "party_sig verification failed");
        // a signature for another leaf of the same party, or another transaction
        req = good.clone();
        req.dispute_script_hex = hex::encode(party_leaf(&user_sk(), [1, 2]).as_bytes());
        refused(&req, "party_sig verification failed");
        req = build_v4_req(&user_sk(), end, NOW - 60, 60_300.0);
        req.party_sig_hex = good.party_sig_hex.clone();
        refused(&req, "party_sig verification failed");
        assert!(
            storage.get_dispute_lock(&good.vtxo_outpoint).is_none(),
            "a refusal locks nothing"
        );

        let res = evaluate_and_sign_dispute_locked(&sk, &good, 60_000.0, 0, NOW, &storage).unwrap();
        let v: serde_json::Value = serde_json::from_str(&signature_record(&good, &res).1).unwrap();
        assert_eq!(v["party_sig_hex"], good.party_sig_hex.clone().unwrap());
        // also to complete the locked transaction
        let mut again = good.clone();
        again.party_sig_hex = None;
        assert!(evaluate_and_sign_dispute_locked(&sk, &again, 60_000.0, 0, NOW, &storage).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v4_the_lp_waits_for_the_end_of_the_term() {
        let sk = oracle_sk();
        let end = NOW + 3_600;
        let req = build_v4_req(&lp_sk(), end, NOW, 60_000.0);
        let e = evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).unwrap_err();
        assert!(
            e.to_string().contains("only the user may force an exit"),
            "{e}"
        );
        let req = build_v4_req(&lp_sk(), end, end, 60_000.0);
        evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, end).unwrap();
        // the user may still, too
        let req = build_v4_req(&user_sk(), end, end, 60_000.0);
        evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, end).unwrap();
    }

    #[test]
    fn v4_the_other_party_can_complete_a_locked_transaction() {
        let sk = oracle_sk();
        let (dir, storage) = temp_storage("v4-lock");
        let end = NOW - 100;
        let mut req = build_v4_req(&user_sk(), end, NOW, 60_000.0);
        evaluate_and_sign_dispute_locked(&sk, &req, 60_000.0, 0, NOW, &storage).unwrap();
        req.dispute_script_hex = hex::encode(party_leaf(&lp_sk(), [0, 2]).as_bytes());
        sign_as(&mut req, &lp_sk());
        evaluate_and_sign_dispute_locked(&sk, &req, 99_000.0, 0, NOW, &storage).unwrap();
        // but not choose another one
        let other = build_v4_req(&lp_sk(), end, NOW, 60_200.0);
        assert!(evaluate_and_sign_dispute_locked(&sk, &other, 60_200.0, 0, NOW, &storage).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v4_refuses_leaves_without_a_party() {
        let sk = oracle_sk();
        let ks = quorum_keys();
        let user = xonly_of(&user_sk());
        let stranger = xonly_of(&SecretKey::from_slice(&[0x99; 32]).unwrap());
        let mut or_leaf = csv_multisig_leaf(&[user, ks[0], ks[2]]).to_bytes();
        or_leaf.push(0x51);
        for (script, why) in [
            (
                csv_multisig_leaf(&[ks[0], ks[2], ks[1]]),
                "neither the user's nor the LP's key",
            ),
            (
                csv_multisig_leaf(&[stranger, ks[0], ks[2]]),
                "neither the user's nor the LP's key",
            ),
            (csv_multisig_leaf(&[ks[2], user]), "not a v4 leaf"),
            (ScriptBuf::from_bytes(or_leaf), "not a v4 leaf"),
        ] {
            let mut req = build_v4_req(&user_sk(), NOW - 1, NOW, 60_000.0);
            req.dispute_leaf_hashes_hex.push(leaf_hash_hex(&script));
            sign_manifest(&mut req);
            req.dispute_script_hex = hex::encode(script.as_bytes());
            sign_as(&mut req, &user_sk());
            let e = evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).unwrap_err();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        }
    }

    #[test]
    fn v4_pays_no_bounty_and_is_no_other_version() {
        let sk = oracle_sk();
        let good = build_v4_req(&user_sk(), NOW - 1, NOW, 60_000.0);
        evaluate_and_sign_dispute(&sk, &good, 60_000.0, 0, NOW).unwrap();
        for v in [2, 3, 5] {
            let mut req = good.clone();
            req.manifest_version = v;
            assert!(
                evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).is_err(),
                "v{v}"
            );
        }
        let mut req = good.clone();
        req.bounty_sats = 1_000;
        let e = evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).unwrap_err();
        assert!(e.to_string().contains("no bounty"), "{e}");
        let mut req = good.clone();
        req.ends_at -= 1;
        assert!(evaluate_and_sign_dispute(&sk, &req, 60_000.0, 0, NOW).is_err());
    }

    /// Cross-language vector shared with p2pFiat (`lp-exit.test.mjs`, watchtower).
    #[test]
    fn manifest_v4_hash_matches_cross_language_vector() {
        let mut req = build_valid_req("short", 3.0, 72_000.0, 0);
        req.contract_id = "pos-vector-1".into();
        req.vtxo_outpoint = format!("{}:0", "aa".repeat(32));
        req.user_pubkey_hex = "11".repeat(32);
        req.lp_pubkey_hex = "22".repeat(32);
        req.vtxo_pk_script_hex = format!("5120{}", "33".repeat(32));
        req.user_payout_script_hex = format!("5120{}", "44".repeat(32));
        req.lp_payout_script_hex = format!("5120{}", "55".repeat(32));
        req.manifest_version = 4;
        req.dispute_leaf_hashes_hex = vec!["bb".repeat(32), "aa".repeat(32), "CC".repeat(32)];
        req.ends_at = 1_795_086_400;
        assert_eq!(
            hex::encode(compute_manifest_hash(&req)),
            "f0ad3dc1ff9de0156c0ebe1b5610967fc5e2930c3563ecce34406b33743d01bf"
        );
    }

    fn build_v7_req_base() -> DisputeRequest {
        let mut req = build_valid_req("short", 3.0, 72_000.0, 0);
        req.manifest_version = 7;
        req.contract_id = "pos-vector-1".into();
        req.vtxo_outpoint = format!("{}:0", "aa".repeat(32));
        req.user_pubkey_hex = "11".repeat(32);
        req.lp_pubkey_hex = "22".repeat(32);
        req.vtxo_pk_script_hex = format!("5120{}", "33".repeat(32));
        req.user_payout_script_hex = format!("5120{}", "44".repeat(32));
        req.lp_payout_script_hex = format!("5120{}", "55".repeat(32));
        req.dispute_script_hex = "51".into();
        req.dispute_leaf_hashes_hex = vec!["bb".repeat(32), "aa".repeat(32), "CC".repeat(32)];
        req.ends_at = 1_795_086_400;
        req.user_ark_script_hex = format!("5120{}", "66".repeat(32));
        req.lp_ark_script_hex = format!("5120{}", "77".repeat(32));
        req.ark_server_pubkey_hex = "88".repeat(32);
        req.slot_interval_secs = 600;
        req.oracle_quorum_threshold = 2;
        req.oracle_pubkeys_hex = vec!["cc".repeat(32), "aa".repeat(32), "BB".repeat(32)];
        req.early_exit_fee_bps = 0;
        req.opening_fee_bps = 10;
        req.fee_payer_role = "user".into();
        req.exit_reserve_sats = 6_667;
        req.oracle_fee_sats = 500;
        req.oracle_payout_scripts = vec![
            OraclePayoutScript {
                pubkey_hex: "cc".repeat(32),
                l1_script_hex: format!("5120{}", "c1".repeat(32)),
                ark_script_hex: format!("5120{}", "c2".repeat(32)),
            },
            OraclePayoutScript {
                pubkey_hex: "aa".repeat(32),
                l1_script_hex: format!("5120{}", "a1".repeat(32)),
                ark_script_hex: format!("5120{}", "a2".repeat(32)),
            },
            OraclePayoutScript {
                pubkey_hex: "BB".repeat(32),
                l1_script_hex: format!("5120{}", "b1".repeat(32)),
                ark_script_hex: format!("5120{}", "b2".repeat(32)),
            },
        ];
        req.wipeout_threshold_bps = 1_000;
        req
    }

    /// Cross-language vector shared with p2pFiat (`manifest-v7.test.mjs`, watchtower).
    #[test]
    fn manifest_v7_hash_matches_cross_language_vector() {
        let req = build_v7_req_base();
        let expected = "f3eb88ee9c0a297acc22ae74c8783006b9fe693fecf6009a0b13b3a69aec2c41";
        assert_eq!(hex::encode(compute_manifest_hash(&req)), expected);

        // Canonicalization: permuting oracle_payout_scripts, oracle_pubkeys_hex, and leaf hashes
        // must produce the identical hash.
        let mut permuted = req;
        permuted.dispute_leaf_hashes_hex.reverse();
        permuted.oracle_pubkeys_hex.reverse();
        permuted.oracle_payout_scripts.reverse();
        assert_eq!(hex::encode(compute_manifest_hash(&permuted)), expected);
    }

    fn xonly_hex(b: u8) -> String {
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());
        hex::encode(kp.x_only_public_key().0.serialize())
    }

    fn build_v7_req_valid_keys() -> DisputeRequest {
        let mut req = build_v7_req_base();
        let mut opks = vec![xonly_hex(0x21), xonly_hex(0x22), xonly_hex(0x23)];
        opks.sort();
        req.oracle_pubkeys_hex = opks;
        req.oracle_payout_scripts = vec![0x21u8, 0x22, 0x23]
            .into_iter()
            .map(|b| OraclePayoutScript {
                pubkey_hex: xonly_hex(b),
                l1_script_hex: hex::encode(p2tr_script(0x90 + b).as_bytes()),
                ark_script_hex: hex::encode(p2tr_script(0xc0 + b).as_bytes()),
            })
            .collect();
        req
    }

    #[test]
    fn v7_manifest_field_validation_and_caps() {
        let base = build_v7_req_valid_keys();
        verify_v7_manifest_fields(&base, None).unwrap();

        // Double-charge: opening_fee_bps > 0 and early_exit_fee_bps > 0 rejected.
        let mut dbl = base.clone();
        dbl.early_exit_fee_bps = 10;
        let err = verify_v7_manifest_fields(&dbl, None).unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot combine opening_fee_bps"),
            "{err:#}"
        );

        // Over-cap opening fee (> 200 bps).
        let mut over_open = base.clone();
        over_open.opening_fee_bps = MAX_OPENING_FEE_BPS + 1;
        assert!(verify_v7_manifest_fields(&over_open, None).is_err());

        // Invalid fee_payer_role.
        let mut bad_role = base.clone();
        bad_role.fee_payer_role = "oracle".into();
        assert!(verify_v7_manifest_fields(&bad_role, None).is_err());

        // Over-cap exit reserve (> 5% + 2 sats slack of pool).
        let mut over_res = base.clone();
        over_res.exit_reserve_sats = (over_res.total_collateral_sats / 20) + 3;
        assert!(verify_v7_manifest_fields(&over_res, None).is_err());

        // Sub-dust or over-cap oracle_fee_sats (when non-zero).
        let mut sub_dust = base.clone();
        sub_dust.oracle_fee_sats = MIN_ORACLE_FEE_SATS - 1;
        assert!(verify_v7_manifest_fields(&sub_dust, None).is_err());
        let mut over_oracle = base.clone();
        over_oracle.oracle_fee_sats = MAX_ORACLE_FEE_SATS + 1;
        assert!(verify_v7_manifest_fields(&over_oracle, None).is_err());

        // Zero oracle_fee_sats with empty oracle_payout_scripts is valid; non-zero with missing entry fails.
        let mut missing_script = base.clone();
        missing_script.oracle_payout_scripts.pop();
        assert!(verify_v7_manifest_fields(&missing_script, None).is_err());

        // Wipeout threshold cap (> 2500 bps).
        let mut over_wipe = base;
        over_wipe.wipeout_threshold_bps = MAX_WIPEOUT_THRESHOLD_BPS + 1;
        assert!(verify_v7_manifest_fields(&over_wipe, None).is_err());
    }

    #[test]
    fn v7_payout_math_opening_fee_vesting_reserve_and_exemptions() {
        let mut req = build_v7_req_valid_keys();
        req.fee_paid_sats = 0;
        req.miner_fee_sats = 0;
        req.exit_reserve_sats = 5_000;
        req.oracle_fee_sats = 500; // 2 signing oracles => 1000 sats oracle fee
        req.opening_fee_bps = 100; // 1.00 USD opening fee
        req.fee_payer_role = "user".into(); // User = taker, LP = maker -> LP refunds if LP forces early
        req.total_collateral_sats = 300_000;
        req.ends_at = req.opened_at + 86_400;
        let spot = 100_000.0; // pool = 290_000 sats (290 USD) after 2*5000 reserves

        // 1. Midpoint early exit (t = T/2):
        //    - LP forces (maker): refunds 50% of opening fee = 0.50 USD (500 sats) to User + LP pays 1000 sats oracle fee from LP reserve.
        //    - User forces (taker): no vesting refund + User pays 1000 sats oracle fee from User reserve.
        req.dispute_timestamp = req.opened_at + 43_200;
        let (u_lp_force, l_lp_force, _) =
            compute_dispute_payouts_v7(&req, spot, &req.lp_pubkey_hex, 2, false).unwrap();
        let (u_user_force, l_user_force, _) =
            compute_dispute_payouts_v7(&req, spot, &req.user_pubkey_hex, 2, false).unwrap();
        assert_eq!(u_lp_force + l_lp_force + 1_000, 300_000);
        assert_eq!(u_user_force + l_user_force + 1_000, 300_000);
        assert_eq!(u_lp_force - u_user_force, 1_500);

        // 2. If fee_payer_role = "lp" (User is maker), User refunds 500 sats to LP when User forces early exit.
        let mut user_maker = req.clone();
        user_maker.fee_payer_role = "lp".into();
        let (u_user_maker_force, _, _) =
            compute_dispute_payouts_v7(&user_maker, spot, &req.user_pubkey_hex, 2, false).unwrap();
        assert_eq!(u_user_force - u_user_maker_force, 500);

        // 3. E8 near_ark_expiry exempts forcing party (User): no vesting check & refuser (LP) pays 1000 sats oracle fee from LP reserve!
        let (u_near_exp, l_near_exp, _) =
            compute_dispute_payouts_v7(&req, spot, &req.user_pubkey_hex, 2, true).unwrap();
        assert_eq!(u_near_exp + l_near_exp + 1_000, 300_000);
        // Same as u_user_force + 1_000 (User keeps full 5,000 sats reserve instead of paying 1,000 sats oracle fee).
        assert_eq!(u_near_exp - u_user_force, 1_000);

        // 4. E7 wipe-out (< 10% counterparty equity): at spot = 36_000, pool = 290_000 sats (104.40 USD),
        //    Short (User) needs ~100.015 USD (~277_819 sats) => LP equity = ~12_181 sats (~4.2% < 10%).
        //    When User forces against near-wipeout LP, User is EXEMPT, so refuser LP pays 1000 sats oracle fee!
        let mut user_maker_wipe = req.clone();
        user_maker_wipe.fee_payer_role = "lp".into(); // would penalize User 1389 sats + 1000 fee if NOT exempt!
        let (u_wipe_u_force, l_wipe_u_force, _) =
            compute_dispute_payouts_v7(&user_maker_wipe, 36_000.0, &req.user_pubkey_hex, 2, false)
                .unwrap();
        assert_eq!(u_wipe_u_force + l_wipe_u_force + 1_000, 300_000);
        // Because wipeout exempts User, compare against wipeout disabled (`wipeout_threshold_bps = 0`):
        let mut no_wipe_exempt = user_maker_wipe.clone();
        no_wipe_exempt.wipeout_threshold_bps = 0;
        let (u_no_exempt, _, _) =
            compute_dispute_payouts_v7(&no_wipe_exempt, 36_000.0, &req.user_pubkey_hex, 2, false)
                .unwrap();
        // Without wipeout exemption, User loses 1000 sats oracle fee + ~1389 sats vesting refund!
        assert!(u_wipe_u_force - u_no_exempt > 2_000);
    }

    fn build_v8_req_base() -> DisputeRequest {
        let mut req = build_v7_req_base();
        req.manifest_version = 8;
        req.watchtower_bounty_sats = 3_333;
        req.watchtower_bounty_script_hex = format!("5120{}", "d1".repeat(32));
        req.watchtower_fee_script_hex = format!("5120{}", "D2".repeat(32));
        req.watchtower_start_at = 1_795_300_000;
        req
    }

    /// Cross-language vector shared with p2pFiat (`manifest-v8.test.mjs`, watchtower).
    #[test]
    fn manifest_v8_hash_matches_cross_language_vector() {
        let req = build_v8_req_base();
        assert_eq!(
            hex::encode(compute_manifest_hash(&req)),
            "51764a797fd2beda54d098ce5668912749f7f5834722d6a87f1432424b6704a6"
        );
        // both parties sign each of the bounty's terms
        let changes: [fn(&mut DisputeRequest); 4] = [
            |r| r.watchtower_bounty_sats += 1,
            |r| r.watchtower_bounty_script_hex = format!("5120{}", "d3".repeat(32)),
            |r| r.watchtower_fee_script_hex = format!("5120{}", "d3".repeat(32)),
            |r| r.watchtower_start_at += 1,
        ];
        for change in changes {
            let mut other = req.clone();
            change(&mut other);
            assert_ne!(compute_manifest_hash(&other), compute_manifest_hash(&req));
        }
    }

    /// Cross-language vector shared with p2pFiat (`manifest-v9.test.mjs`) and its watchtower.
    #[test]
    fn manifest_v9_hash_matches_cross_language_vector() {
        let mut req = build_v8_req_base();
        req.manifest_version = 9;
        req.long_exit_delay_secs = 86_528;
        assert_eq!(
            hex::encode(compute_manifest_hash(&req)),
            "d180cb451eaabc322f95de8408a55736b3c2a720fcb07de7f5c312b54eb9cdaa"
        );
        // both parties sign the lock
        let hash = compute_manifest_hash(&req);
        req.long_exit_delay_secs -= 512;
        assert_ne!(compute_manifest_hash(&req), hash);
    }

    #[test]
    fn v8_bounty_fields_are_capped_and_complete() {
        let mut base = build_v7_req_valid_keys();
        base.manifest_version = 8;
        verify_v7_manifest_fields(&base, None).unwrap(); // no bounty agreed
        base.watchtower_bounty_sats = max_bounty_sats(base.total_collateral_sats);
        base.watchtower_bounty_script_hex = format!("5120{}", "d1".repeat(32));
        base.watchtower_fee_script_hex = format!("5120{}", "d2".repeat(32));
        base.watchtower_start_at = base.opened_at + 1;
        verify_v7_manifest_fields(&base, None).unwrap();
        let changes: [fn(&mut DisputeRequest); 7] = [
            |r| r.watchtower_bounty_sats += 1,
            |r| r.watchtower_bounty_sats = DUST_SATS - 1,
            |r| r.watchtower_bounty_sats = 0,
            |r| r.watchtower_bounty_script_hex.clear(),
            |r| r.watchtower_fee_script_hex = "51024e73".into(),
            |r| r.watchtower_start_at = 0,
            |r| r.watchtower_start_at = r.opened_at,
        ];
        for change in changes {
            let mut bad = base.clone();
            change(&mut bad);
            assert!(verify_v7_manifest_fields(&bad, None).is_err());
        }
    }

    /// Vector shared with p2pFiat (`manifest-v8.test.mjs`).
    #[test]
    fn v8_both_parties_bear_half_of_the_bounty() {
        let mut req = build_v7_req_valid_keys();
        req.manifest_version = 8;
        req.total_collateral_sats = 300_000;
        req.exit_reserve_sats = 5_000;
        req.oracle_fee_sats = 500;
        req.miner_fee_sats = 350;
        req.ends_at = req.opened_at + 86_400;
        req.dispute_timestamp = req.ends_at;
        for forcing in [req.user_pubkey_hex.clone(), req.lp_pubkey_hex.clone()] {
            req.bounty_sats = 0;
            let (u0, l0, _) =
                compute_dispute_payouts_v7(&req, 100_000.0, &forcing, 2, false).unwrap();
            req.bounty_sats = 2_999;
            let (u, l, _) =
                compute_dispute_payouts_v7(&req, 100_000.0, &forcing, 2, false).unwrap();
            assert_eq!((u0 - u, l0 - l), (1_500, 1_499));
            assert_eq!(u + l + 2_999 + 1_000 + 350, 300_000);
        }
    }

    /// The same numbers as in p2pFiat's test of that name (`manifest-v8.test.mjs`).
    #[test]
    fn v8_payouts_match_p2pfiat() {
        let mut req = build_v7_req_valid_keys();
        req.manifest_version = 8;
        req.total_collateral_sats = 300_000;
        req.notional_fiat = 100.0;
        req.opened_at = 1_795_000_000;
        req.ends_at = req.opened_at + 86_400;
        req.exit_reserve_sats = 5_000;
        req.miner_fee_sats = 350;
        req.bounty_sats = 2_999;
        let mut at = |forcing: String, secs: u64| {
            req.dispute_timestamp = req.opened_at + secs;
            let (u, l, _) =
                compute_dispute_payouts_v7(&req, 61_234.56, &forcing, 2, false).unwrap();
            (u, l)
        };
        let (user, lp) = ("11".repeat(32), "22".repeat(32));
        assert_eq!(at(user.clone(), 86_400), (166_855, 128_796));
        assert_eq!(at(lp.clone(), 86_400), (165_505, 130_146));
        assert_eq!(at(user, 43_200), (165_481, 130_170));
        assert_eq!(at(lp, 43_200), (166_913, 128_738));
    }
}
