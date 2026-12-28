//! Manifest v5: a forced exit settled inside Arkade instead of onchain (`dispute_mode: "ark"`).
//!
//! A v5 contract has, next to the v4 leaves, offchain dispute leaves without a delay:
//! `<party> CHECKSIGVERIFY <O_1> CHECKSIGVERIFY ... <O_k> CHECKSIGVERIFY <server> CHECKSIG`. Arkade
//! spends a coin offchain through two transactions, and the oracle signs both:
//! - the **checkpoint** spends the contract coin to one output of the same amount, whose script has
//!   two leaves: the server's unroll leaf (`<delay> CSV DROP <server> CHECKSIG`) and the dispute
//!   leaf, plus a zero-value P2A anchor;
//! - the **Ark transaction** spends that output to the two Ark payout scripts of the manifest, plus
//!   a zero-value P2A anchor. No miner fee, no bounty.
//!
//! The oracle rebuilds the checkpoint output from the two leaves, so neither the party nor the
//! Arkade operator can route the coin anywhere else, and checks the payout as for an onchain
//! dispute. The rules for who may ask are those of v4: the user at any time, the LP from the end of
//! the term on, and the party of the leaf signs both transactions first.

use crate::dispute::{
    check_dispute_leaf, check_exact_payout_ctx, check_term_over, compute_dispute_payouts,
    locked_long_key, oracle_xonly, resolve_v7_oracle_outputs, sign_sighash, DisputeRequest,
    DisputeResponse, MAX_SPOT_DRIFT_RATIO, PAYOUT_TOLERANCE_SATS,
};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use kormir::bitcoin::absolute::LockTime;
use kormir::bitcoin::consensus::deserialize;
use kormir::bitcoin::hashes::Hash;
use kormir::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CLTV, OP_CSV, OP_DROP};
use kormir::bitcoin::psbt::Psbt;
use kormir::bitcoin::script::Instruction;
use kormir::bitcoin::secp256k1::schnorr::Signature as SchnorrSig;
use kormir::bitcoin::secp256k1::{Message, Secp256k1, SecretKey, XOnlyPublicKey};
use kormir::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use kormir::bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
use kormir::bitcoin::transaction::Version;
use kormir::bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut};
use std::str::FromStr;

/// The request asks for an offchain (Arkade) dispute.
pub const ARK_MODE: &str = "ark";
/// Two-phase offchain signing Stage 1: oracle returns only `ark_signature_hex`.
pub const ARK_STAGE_ARK: &str = "ark";
/// Two-phase offchain signing Stage 2: caller presents server-signed `final_ark_tx_b64` PSBT,
/// oracle publishes it in `kind: 8881`, and releases `ck_signature_hex`.
pub const ARK_STAGE_CHECKPOINT: &str = "checkpoint";
/// Pay-to-anchor (`OP_1 <0x4e73>`): the zero-value output every Arkade transaction ends with.
const P2A_SCRIPT: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
/// BIP-341 NUMS point Arkade uses as the internal key of every VTXO and checkpoint script.
const NUMS_INTERNAL_KEY_HEX: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// The keys of an offchain dispute leaf, in script order (party, oracles, server), and the time it
/// opens at when it is a locked one (v9).
pub type ArkLeafKeys = ([u8; 32], Vec<[u8; 32]>, [u8; 32], Option<u64>);

pub fn is_ark(req: &DisputeRequest) -> bool {
    req.dispute_mode.trim().eq_ignore_ascii_case(ARK_MODE)
}

pub fn is_ark_checkpoint_stage(req: &DisputeRequest) -> bool {
    is_ark(req)
        && req
            .ark_stage
            .trim()
            .eq_ignore_ascii_case(ARK_STAGE_CHECKPOINT)
}

fn instructions(script: &ScriptBuf) -> Result<Vec<Instruction<'_>>> {
    script
        .instructions()
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("undecodable leaf: {e}"))
}

fn push_key(ins: &Instruction) -> Option<[u8; 32]> {
    match ins {
        Instruction::PushBytes(b) => <[u8; 32]>::try_from(b.as_bytes()).ok(),
        _ => None,
    }
}

/// The keys of an offchain dispute leaf, which must be exactly
/// `<party> CHECKSIGVERIFY (<oracle> CHECKSIGVERIFY)+ <server> CHECKSIG`: no delay, at least two
/// oracles. The long side's leaf of a v9 contract starts with `<time> CLTV DROP`.
pub fn ark_leaf_keys(script: &ScriptBuf) -> Result<ArkLeafKeys> {
    let mut ins = instructions(script)?;
    let not_ark = || anyhow::anyhow!("dispute leaf is not a v5 offchain leaf");
    let mut opens_at = None;
    if matches!(ins.get(1), Some(Instruction::Op(o)) if *o == OP_CLTV) {
        ensure!(
            matches!(ins.get(2), Some(Instruction::Op(o)) if *o == OP_DROP),
            not_ark()
        );
        let at = ins[0].script_num().ok_or_else(not_ark)?;
        opens_at = Some(u64::try_from(at).map_err(|_| not_ark())?);
        ins.drain(..3);
    }
    ensure!(ins.len() >= 8 && ins.len() % 2 == 0, not_ark());
    let mut keys = Vec::with_capacity(ins.len() / 2);
    for i in (0..ins.len()).step_by(2) {
        let want = if i + 2 == ins.len() {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGVERIFY
        };
        let key = push_key(&ins[i]).ok_or_else(not_ark)?;
        ensure!(
            matches!(ins[i + 1], Instruction::Op(o) if o == want),
            not_ark()
        );
        keys.push(key);
    }
    let server = keys.pop().ok_or_else(not_ark)?;
    let party = keys.remove(0);
    Ok((party, keys, server, opens_at))
}

/// The server key of Arkade's checkpoint leaf, which must be exactly
/// `<delay> CSV DROP <server> CHECKSIG` with an enabled relative delay.
fn checkpoint_leaf_key(script: &ScriptBuf) -> Result<[u8; 32]> {
    let ins = instructions(script)?;
    let not_ck =
        || anyhow::anyhow!("checkpoint_tapscript_hex is not `<delay> CSV DROP <server> CHECKSIG`");
    ensure!(ins.len() == 5, not_ck());
    let delay = ins[0].script_num().ok_or_else(not_ck)?;
    ensure!(
        delay > 0 && delay & (1 << 31) == 0,
        "the checkpoint leaf has no delay"
    );
    ensure!(
        matches!(ins[1], Instruction::Op(o) if o == OP_CSV),
        not_ck()
    );
    ensure!(
        matches!(ins[2], Instruction::Op(o) if o == OP_DROP),
        not_ck()
    );
    ensure!(
        matches!(ins[4], Instruction::Op(o) if o == OP_CHECKSIG),
        not_ck()
    );
    push_key(&ins[3]).ok_or_else(not_ck)
}

/// The P2TR script of Arkade's checkpoint output for these two leaves (NUMS internal key).
pub fn checkpoint_output_script(
    checkpoint_leaf: &ScriptBuf,
    dispute_leaf: &ScriptBuf,
) -> Result<ScriptBuf> {
    let secp = Secp256k1::verification_only();
    let internal = XOnlyPublicKey::from_str(NUMS_INTERNAL_KEY_HEX).expect("valid NUMS key");
    let spend = TaprootBuilder::new()
        .add_leaf(1, checkpoint_leaf.clone())
        .and_then(|b| b.add_leaf(1, dispute_leaf.clone()))
        .map_err(|e| anyhow::anyhow!("taproot tree: {e}"))?
        .finalize(&secp, internal)
        .map_err(|_| anyhow::anyhow!("cannot finalize the checkpoint taproot tree"))?;
    Ok(ScriptBuf::new_p2tr(
        &secp,
        spend.internal_key(),
        spend.merkle_root(),
    ))
}

fn hex_script(field: &str, value: &str) -> Result<ScriptBuf> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("invalid {field}"))?;
    ensure!(!bytes.is_empty(), "{field} must be non-empty");
    Ok(ScriptBuf::from_bytes(bytes))
}

fn parse_tx(field: &str, value: &str) -> Result<Transaction> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("invalid {field}"))?;
    deserialize(&bytes).with_context(|| format!("{field} is not a transaction"))
}

fn is_anchor(out: &TxOut) -> bool {
    out.value == Amount::ZERO && out.script_pubkey.as_bytes() == P2A_SCRIPT
}

fn tapscript_sighash(tx: &Transaction, prevout: TxOut, leaf_hash: TapLeafHash) -> Result<[u8; 32]> {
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

fn verify_sig(field: &str, sig_hex: Option<&str>, sighash: [u8; 32], key: &[u8; 32]) -> Result<()> {
    let sig_hex = sig_hex.unwrap_or("").trim();
    ensure!(
        !sig_hex.is_empty(),
        "{field} is missing: the party of the leaf must sign both transactions first"
    );
    let sig =
        SchnorrSig::from_slice(&hex::decode(sig_hex).with_context(|| format!("invalid {field}"))?)
            .with_context(|| format!("invalid {field}"))?;
    let pk = XOnlyPublicKey::from_slice(key).context("invalid party key")?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(sighash), &pk)
        .with_context(|| format!("{field} verification failed"))
}

/// A checked offchain dispute: both transactions, their sighashes and the payouts.
pub struct ArkDispute {
    pub leaf_hash: TapLeafHash,
    pub ark_txid: String,
    pub ark_sighash: [u8; 32],
    pub ck_sighash: [u8; 32],
    pub user_sats: u64,
    pub lp_sats: u64,
    pub oracle_count: usize,
    pub total_oracle_fees: u64,
    pub party: [u8; 32],
    pub leaf_oracles: Vec<[u8; 32]>,
    pub server: [u8; 32],
    pub dispute_leaf: ScriptBuf,
    pub ck_output0: TxOut,
}

/// Every check of an offchain dispute but the price: the manifest's v5+ fields, the leaf, who asks,
/// the shape of both transactions, and the party's signatures on both. Call after the manifest
/// signatures are verified.
pub fn check_ark_dispute(
    req: &DisputeRequest,
    oracle: &XOnlyPublicKey,
    now: u64,
) -> Result<ArkDispute> {
    ensure!(
        matches!(req.manifest_version, 5..=9),
        "an offchain dispute needs a v5 to v9 manifest"
    );
    ensure!(req.bounty_sats == 0, "an offchain dispute pays no bounty");
    ensure!(
        req.miner_fee_sats == 0,
        "an offchain dispute pays no miner fee"
    );

    // the leaf: committed, with this oracle's key, the server of the manifest last
    let leaf_hash = check_dispute_leaf(req, oracle)?;
    let leaf = hex_script("dispute_script_hex", &req.dispute_script_hex)?;
    let (party, leaf_oracles, server, opens_at) = ark_leaf_keys(&leaf)?;
    // v9: the long side's leaf, and only that one, opens at the end of the term
    let locked = locked_long_key(req).is_some_and(|long| long == hex::encode(party));
    ensure!(
        opens_at == locked.then_some(req.ends_at),
        "the dispute leaf opens at {opens_at:?}, not as its manifest says"
    );
    check_term_over(req, &hex::encode(party), now)?;
    let lock_time = match opens_at {
        Some(at) => LockTime::from_consensus(u32::try_from(at).context("time lock out of range")?),
        None => LockTime::ZERO,
    };
    let oracle_outs = resolve_v7_oracle_outputs(req, &leaf_oracles, true)?;
    let oracle_count = oracle_outs.len();
    let total_oracle_fees: u64 = oracle_outs.iter().map(|(_, a)| *a).sum();
    ensure!(
        hex::encode(server).eq_ignore_ascii_case(req.ark_server_pubkey_hex.trim()),
        "the dispute leaf does not end with the manifest's Arkade server key"
    );

    // who asks:
    // - v5: the user at any time, the LP from the end of the term on (as v4)
    // - v6: Phase 1 ExitRequestLock already enforced side authorization; either party may finish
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

    // the checkpoint: the contract coin, whole, to Arkade's checkpoint output of these two leaves.
    // Arkade's checkpoint leaf holds its forfeit key, not the key that signs: that it is Arkade's own
    // leaf is checked against what Arkade publishes (`chain::check_ark_info`) before a first signature.
    let ck_leaf = hex_script("checkpoint_tapscript_hex", &req.checkpoint_tapscript_hex)?;
    checkpoint_leaf_key(&ck_leaf)?;
    let ck = parse_tx("raw_ck_tx_hex", &req.raw_ck_tx_hex)?;
    ensure!(ck.version == Version(3), "the checkpoint must be version 3");
    ensure!(
        ck.lock_time == lock_time,
        "the checkpoint must have lock time {lock_time}"
    );
    ensure!(
        ck.input.len() == 1,
        "the checkpoint must have exactly 1 input"
    );
    // a final sequence would switch the lock time off, and the leaf could not be spent
    ensure!(
        opens_at.is_none() || ck.input[0].sequence == Sequence::ENABLE_LOCKTIME_NO_RBF,
        "the checkpoint does not enable its lock time"
    );
    ensure!(
        !ck.input[0].sequence.is_relative_lock_time(),
        "the checkpoint has a relative lock its leaf does not ask for"
    );
    let outpoint = OutPoint::from_str(req.vtxo_outpoint.trim())
        .context("invalid vtxo_outpoint (expected txid:vout)")?;
    ensure!(
        ck.input[0].previous_output == outpoint,
        "the checkpoint does not spend the manifest's coin"
    );
    ensure!(
        ck.output.len() == 2,
        "the checkpoint must have 2 outputs (got {})",
        ck.output.len()
    );
    let total = Amount::from_sat(req.total_collateral_sats);
    ensure!(
        ck.output[0].value == total,
        "the checkpoint does not keep the whole coin"
    );
    ensure!(
        ck.output[0].script_pubkey == checkpoint_output_script(&ck_leaf, &leaf)?,
        "the checkpoint output is not Arkade's checkpoint for this dispute leaf"
    );
    ensure!(
        is_anchor(&ck.output[1]),
        "checkpoint output[1] is not a zero-value P2A anchor"
    );

    // the Ark transaction: the checkpoint output to the manifest's two Ark scripts
    let ark = parse_tx("raw_tx_hex", &req.raw_tx_hex)?;
    ensure!(
        ark.version == Version(3),
        "the Ark transaction must be version 3"
    );
    ensure!(
        ark.lock_time == lock_time,
        "the Ark transaction must have lock time {lock_time}"
    );
    ensure!(
        ark.input.len() == 1,
        "the Ark transaction must have exactly 1 input"
    );
    ensure!(
        opens_at.is_none() || ark.input[0].sequence == Sequence::ENABLE_LOCKTIME_NO_RBF,
        "the Ark transaction does not enable its lock time"
    );
    ensure!(
        !ark.input[0].sequence.is_relative_lock_time(),
        "the Ark transaction has a relative lock its leaf does not ask for"
    );
    ensure!(
        ark.input[0].previous_output == OutPoint::new(ck.compute_txid(), 0),
        "the Ark transaction does not spend the checkpoint"
    );
    let expected_ark_outs = 2 + oracle_count + 1;
    ensure!(
        ark.output.len() == expected_ark_outs,
        "the Ark transaction must have {expected_ark_outs} outputs (got {})",
        ark.output.len()
    );
    let user_script = hex_script("user_ark_script_hex", &req.user_ark_script_hex)?;
    let lp_script = hex_script("lp_ark_script_hex", &req.lp_ark_script_hex)?;
    ensure!(
        ark.output[0].script_pubkey == user_script,
        "output[0] is not the manifest's user Ark script"
    );
    ensure!(
        ark.output[1].script_pubkey == lp_script,
        "output[1] is not the manifest's LP Ark script"
    );
    for (idx, (exp_script, exp_amt)) in oracle_outs.iter().enumerate() {
        let out = &ark.output[2 + idx];
        ensure!(
            out.script_pubkey == *exp_script && out.value.to_sat() == *exp_amt,
            "Ark output[{}] oracle fee mismatch: got {} sats, expected {exp_amt} sats",
            2 + idx,
            out.value.to_sat()
        );
    }
    ensure!(
        is_anchor(&ark.output[2 + oracle_count]),
        "Ark output[{}] is not a zero-value P2A anchor",
        2 + oracle_count
    );
    let user_sats = ark.output[0].value.to_sat();
    let lp_sats = ark.output[1].value.to_sat();
    ensure!(
        user_sats
            .checked_add(lp_sats)
            .and_then(|s| s.checked_add(total_oracle_fees))
            == Some(req.total_collateral_sats),
        "the payouts ({user_sats} + {lp_sats} + {total_oracle_fees}) must add up to the coin ({})",
        req.total_collateral_sats
    );

    // the party signed both, for this leaf
    let vtxo_script = hex_script("vtxo_pk_script_hex", &req.vtxo_pk_script_hex)?;
    let ck_sighash = tapscript_sighash(
        &ck,
        TxOut {
            value: total,
            script_pubkey: vtxo_script,
        },
        leaf_hash,
    )?;
    let ark_sighash = tapscript_sighash(&ark, ck.output[0].clone(), leaf_hash)?;
    verify_sig(
        "party_ck_sig_hex",
        req.party_ck_sig_hex.as_deref(),
        ck_sighash,
        &party,
    )?;
    verify_sig(
        "party_ark_sig_hex",
        req.party_ark_sig_hex.as_deref(),
        ark_sighash,
        &party,
    )?;

    Ok(ArkDispute {
        leaf_hash,
        ark_txid: ark.compute_txid().to_string(),
        ark_sighash,
        ck_sighash,
        user_sats,
        lp_sats,
        oracle_count,
        total_oracle_fees,
        party,
        leaf_oracles,
        server,
        dispute_leaf: leaf,
        ck_output0: ck.output[0].clone(),
    })
}

/// The user's payout lies in the ±1% band around the oracle's own spot price, as onchain.
fn check_price(req: &DisputeRequest, d: &ArkDispute, live_spot_price: f64) -> Result<f64> {
    let (center, _, accrued_fiat) = compute_dispute_payouts(req, live_spot_price)?;
    let (lo, _, _) = compute_dispute_payouts(req, live_spot_price * (1.0 - MAX_SPOT_DRIFT_RATIO))?;
    let (hi, _, _) = compute_dispute_payouts(req, live_spot_price * (1.0 + MAX_SPOT_DRIFT_RATIO))?;
    let min_user = lo.min(hi).saturating_sub(PAYOUT_TOLERANCE_SATS);
    let max_user = lo.max(hi).saturating_add(PAYOUT_TOLERANCE_SATS);
    ensure!(
        (min_user..=max_user).contains(&d.user_sats),
        "output[0] user payout mismatch: tx has {} sats, fair band is [{min_user}..={max_user}] (center {center}) at spot {live_spot_price:.2}",
        d.user_sats
    );
    Ok(accrued_fiat)
}

/// A client may claim the sighashes it computed; they must be the oracle's own.
fn check_claim(field: &str, claimed: Option<&str>, computed: [u8; 32]) -> Result<()> {
    let claimed = claimed.unwrap_or("").trim().to_lowercase();
    if !claimed.is_empty() && claimed != hex::encode(computed) {
        bail!(
            "{field} mismatch: client claimed {claimed}, oracle computed {}",
            hex::encode(computed)
        );
    }
    Ok(())
}

/// Verify that `req.final_ark_tx_b64` is a self-contained PSBT for `d.ark_txid` carrying the
/// exact verified checkpoint prevout, Taproot control block commitment, and valid BIP-342
/// `SigHash::DEFAULT` Schnorr signatures from `party`, all `k` leaf oracles, and the Arkade server.
fn verify_final_ark_tx_psbt(req: &DisputeRequest, d: &ArkDispute) -> Result<()> {
    let b64 = req.final_ark_tx_b64.trim();
    ensure!(
        !b64.is_empty(),
        "final_ark_tx_b64 is required for ark_stage=\"checkpoint\""
    );
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("invalid final_ark_tx_b64 base64")?;
    let psbt = Psbt::deserialize(&raw).context("invalid final_ark_tx_b64 PSBT")?;
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    ensure!(
        txid == d.ark_txid,
        "final_ark_tx_b64 txid {txid} does not match expected {}",
        d.ark_txid
    );
    ensure!(
        psbt.inputs.len() == 1,
        "final_ark_tx_b64 must have exactly 1 input (got {})",
        psbt.inputs.len()
    );
    let inp = &psbt.inputs[0];
    ensure!(
        inp.witness_utxo.as_ref() == Some(&d.ck_output0),
        "final_ark_tx_b64 input[0] witness_utxo does not match verified checkpoint output"
    );
    let spk_bytes = d.ck_output0.script_pubkey.as_bytes();
    ensure!(
        spk_bytes.len() == 34 && spk_bytes[0] == 0x51 && spk_bytes[1] == 0x20,
        "checkpoint output is not P2TR"
    );
    let ck_output_key =
        XOnlyPublicKey::from_slice(&spk_bytes[2..34]).context("invalid checkpoint P2TR key")?;
    let secp = Secp256k1::verification_only();
    let has_valid_tap_script = inp.tap_scripts.iter().any(|(cb, (script, ver))| {
        *ver == LeafVersion::TapScript
            && *script == d.dispute_leaf
            && cb.verify_taproot_commitment(&secp, ck_output_key, script)
    });
    ensure!(
        has_valid_tap_script,
        "final_ark_tx_b64 input[0] lacks valid tap_scripts control block for the dispute leaf"
    );

    let msg = Message::from_digest(d.ark_sighash);
    let mut required_keys: Vec<(&str, [u8; 32])> = Vec::with_capacity(2 + d.leaf_oracles.len());
    required_keys.push(("party", d.party));
    for ok in &d.leaf_oracles {
        required_keys.push(("oracle", *ok));
    }
    required_keys.push(("server", d.server));
    for (role, key_bytes) in required_keys {
        let pk = XOnlyPublicKey::from_slice(&key_bytes).context("invalid leaf public key")?;
        let sig = inp
            .tap_script_sigs
            .get(&(pk, d.leaf_hash))
            .with_context(|| {
                format!(
                    "final_ark_tx_b64 lacks {role} signature for key {}",
                    hex::encode(key_bytes)
                )
            })?;
        ensure!(
            sig.sighash_type == TapSighashType::Default,
            "final_ark_tx_b64 {role} signature must use SigHash::DEFAULT"
        );
        secp.verify_schnorr(&sig.signature, &msg, &pk)
            .with_context(|| {
                format!(
                    "final_ark_tx_b64 {role} signature verification failed for key {}",
                    hex::encode(key_bytes)
                )
            })?;
    }
    Ok(())
}

/// Sign an offchain dispute according to `req.ark_stage`:
/// - `""` or `"ark"`: returns only `ark_signature_hex` (withholding `ck_signature_hex`).
/// - `"checkpoint"`: verifies `req.final_ark_tx_b64` (including Arkade server signature) and
///   releases both `ark_signature_hex` and `ck_signature_hex`.
fn sign_ark_stage(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    d: &ArkDispute,
    base: DisputeResponse,
) -> Result<DisputeResponse> {
    check_claim(
        "ark_sighash_hex",
        req.ark_sighash_hex.as_deref(),
        d.ark_sighash,
    )?;
    check_claim(
        "ck_sighash_hex",
        req.ck_sighash_hex.as_deref(),
        d.ck_sighash,
    )?;
    let stage = req.ark_stage.trim().to_ascii_lowercase();
    match stage.as_str() {
        "" | ARK_STAGE_ARK => {
            // `sign_sighash` also compares `sighash_hex`, which an offchain request leaves empty
            let (ark_sighash_hex, ark_sig, xonly) = sign_sighash(oracle_sk, req, d.ark_sighash)?;
            Ok(DisputeResponse {
                oracle_pubkey_hex: hex::encode(xonly.serialize()),
                sighash_hex: ark_sighash_hex,
                signature_hex: ark_sig.clone(),
                txid_hex: d.ark_txid.clone(),
                leaf_hash_hex: d.leaf_hash.to_string(),
                ark_signature_hex: ark_sig,
                ck_sighash_hex: hex::encode(d.ck_sighash),
                ck_signature_hex: String::new(),
                ark_stage_one: true,
                ..base
            })
        }
        ARK_STAGE_CHECKPOINT => {
            verify_final_ark_tx_psbt(req, d)?;
            let (ark_sighash_hex, ark_sig, xonly) = sign_sighash(oracle_sk, req, d.ark_sighash)?;
            let (ck_sighash_hex, ck_sig, _) = sign_sighash(oracle_sk, req, d.ck_sighash)?;
            Ok(DisputeResponse {
                oracle_pubkey_hex: hex::encode(xonly.serialize()),
                sighash_hex: ark_sighash_hex,
                signature_hex: ark_sig.clone(),
                txid_hex: d.ark_txid.clone(),
                leaf_hash_hex: d.leaf_hash.to_string(),
                ark_signature_hex: ark_sig,
                ck_sighash_hex,
                ck_signature_hex: ck_sig,
                ark_stage_one: false,
                ..base
            })
        }
        _ => bail!(
            "unsupported ark_stage {:?} (expected \"ark\" or \"checkpoint\")",
            req.ark_stage
        ),
    }
}

/// First signature (v5): every check, the price included (±1% band), then the signature of `ark_stage`.
pub fn evaluate_and_sign(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    live_spot_price: f64,
    now: u64,
) -> Result<DisputeResponse> {
    let d = check_ark_dispute(req, &oracle_xonly(oracle_sk), now)?;
    let accrued_fiat = check_price(req, &d, live_spot_price)?;
    let base = DisputeResponse {
        contract_id: req.contract_id.clone(),
        oracle_pubkey_hex: String::new(),
        currency: req.currency.to_uppercase(),
        live_spot_price,
        user_payout_sats: d.user_sats,
        lp_payout_sats: d.lp_sats,
        bounty_sats: 0,
        accrued_fiat,
        sighash_hex: String::new(),
        signature_hex: String::new(),
        txid_hex: String::new(),
        leaf_hash_hex: String::new(),
        ark_signature_hex: String::new(),
        ck_sighash_hex: String::new(),
        ck_signature_hex: String::new(),
        ark_stage_one: false,
    };
    sign_ark_stage(oracle_sk, req, &d, base)
}

/// First signature (v6+ Blind Oracle): exact slot price (±1 sat rounding, zero 1% band), staged per `ark_stage`.
pub fn evaluate_and_sign_exact(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    exact_spot_price: f64,
    now: u64,
) -> Result<DisputeResponse> {
    evaluate_and_sign_exact_ctx(oracle_sk, req, exact_spot_price, now, None, None)
}

pub(crate) fn evaluate_and_sign_exact_ctx(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    exact_spot_price: f64,
    now: u64,
    forcing_party_override: Option<&str>,
    near_ark_expiry_override: Option<bool>,
) -> Result<DisputeResponse> {
    let d = check_ark_dispute(req, &oracle_xonly(oracle_sk), now)?;
    let party_hex = hex::encode(d.party);
    let forcing_hex = forcing_party_override.unwrap_or(&party_hex);
    let near_expiry = near_ark_expiry_override.unwrap_or(req.near_ark_expiry);
    let accrued_fiat = check_exact_payout_ctx(
        req,
        d.user_sats,
        exact_spot_price,
        forcing_hex,
        d.oracle_count,
        near_expiry,
    )?;
    let base = DisputeResponse {
        contract_id: req.contract_id.clone(),
        oracle_pubkey_hex: String::new(),
        currency: req.currency.to_uppercase(),
        live_spot_price: exact_spot_price,
        user_payout_sats: d.user_sats,
        lp_payout_sats: d.lp_sats,
        bounty_sats: 0,
        accrued_fiat,
        sighash_hex: String::new(),
        signature_hex: String::new(),
        txid_hex: String::new(),
        leaf_hash_hex: String::new(),
        ark_signature_hex: String::new(),
        ck_sighash_hex: String::new(),
        ck_signature_hex: String::new(),
        ark_stage_one: false,
    };
    sign_ark_stage(oracle_sk, req, &d, base)
}

/// The coin is locked to an earlier signature: only the same Ark transaction (which also fixes the
/// checkpoint) is signed again, for any committed leaf with this oracle's key, without re-pricing.
/// In v7 with oracle fees, a Round-2 fallback leaf changes the oracle outputs & txid while preserving
/// exact user and LP payouts. In v9 the leaves of the two sides have other lock times, which changes
/// the txid too.
pub fn resign_locked(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    existing: DisputeResponse,
    now: u64,
) -> Result<DisputeResponse> {
    let d = check_ark_dispute(req, &oracle_xonly(oracle_sk), now)?;
    let allow_other_leaf =
        ((req.manifest_version >= 7 && req.oracle_fee_sats > 0 && d.total_oracle_fees > 0)
            || req.manifest_version >= 9)
            && d.leaf_hash.to_string() != existing.leaf_hash_hex
            && d.user_sats == existing.user_payout_sats
            && d.lp_sats == existing.lp_payout_sats;
    ensure!(
        existing.txid_hex == d.ark_txid || allow_other_leaf,
        "vtxo_outpoint {} already signed for dispute tx {} (sighash {}); single-sign lock prevents cherry-picking",
        req.vtxo_outpoint,
        if existing.txid_hex.is_empty() { "(pre-v2 lock)" } else { existing.txid_hex.as_str() },
        existing.sighash_hex
    );
    sign_ark_stage(oracle_sk, req, &d, existing)
}

/// The party check for an offchain request, used where a dispute is only screened (no signing).
pub fn check_party(req: &DisputeRequest, oracle: &XOnlyPublicKey, now: u64) -> Result<()> {
    check_ark_dispute(req, oracle, now).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispute::{
        compute_manifest_hash, evaluate_and_sign_dispute, evaluate_and_sign_dispute_locked,
    };
    use kormir::bitcoin::secp256k1::Keypair;

    const FIXTURE: &str = include_str!("../tests/data/v5-offchain-dispute.json");
    /// Five days into the term, as in the fixture.
    const NOW: u64 = 1_795_000_000 + 5 * 86_400 + 10;
    const SPOT: f64 = 100_000.0;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).unwrap()
    }
    fn sk(fill: u8) -> SecretKey {
        SecretKey::from_slice(&[fill; 32]).unwrap()
    }

    /// The request the p2pFiat app sends for the fixture; only the user's manifest signature is
    /// made here (the LP's is the JavaScript one).
    fn request() -> DisputeRequest {
        let f = fixture();
        let mut v = f["manifest"].clone();
        let o = v.as_object_mut().unwrap();
        o.insert(
            "dispute_timestamp".into(),
            (1_795_000_000u64 + 5 * 86_400).into(),
        );
        o.insert("bounty_sats".into(), 0.into());
        o.insert("miner_fee_sats".into(), 0.into());
        o.insert("fee_paid_sats".into(), 0.into());
        o.insert("user_manifest_sig_hex".into(), "".into());
        o.insert("dispute_mode".into(), "ark".into());
        for k in [
            "dispute_script_hex",
            "checkpoint_tapscript_hex",
            "raw_tx_hex",
            "raw_ck_tx_hex",
            "ark_sighash_hex",
            "ck_sighash_hex",
            "party_ark_sig_hex",
            "party_ck_sig_hex",
        ] {
            o.insert(k.into(), f[k].clone());
        }
        let mut req: DisputeRequest = serde_json::from_value(v).unwrap();
        let secp = Secp256k1::new();
        let msg = Message::from_digest(compute_manifest_hash(&req));
        let user = Keypair::from_secret_key(&secp, &sk(0x33));
        req.user_manifest_sig_hex =
            hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &user).as_ref());
        req
    }

    #[test]
    fn signs_the_dispute_p2pfiat_builds() {
        let f = fixture();
        let req = request();
        // Stage 1 (""): returns ark_signature_hex and withholds ck_signature_hex
        let res = evaluate_and_sign_dispute(&sk(0x22), &req, SPOT, 0, NOW).unwrap();
        assert_eq!(res.sighash_hex, f["ark_sighash_hex"].as_str().unwrap());
        assert_eq!(res.ck_sighash_hex, f["ck_sighash_hex"].as_str().unwrap());
        assert_eq!(res.signature_hex, res.ark_signature_hex);
        assert!(res.ck_signature_hex.is_empty());
        assert_eq!(res.user_payout_sats, f["user_sats"].as_u64().unwrap());
        assert_eq!(res.lp_payout_sats, f["lp_sats"].as_u64().unwrap());
        let secp = Secp256k1::verification_only();
        let oracle = oracle_xonly(&sk(0x22));
        let sig = SchnorrSig::from_slice(&hex::decode(&res.ark_signature_hex).unwrap()).unwrap();
        let msg = Message::from_digest(
            <[u8; 32]>::try_from(hex::decode(&res.sighash_hex).unwrap()).unwrap(),
        );
        secp.verify_schnorr(&sig, &msg, &oracle).unwrap();

        let (_outpoint, rec_json) = crate::dispute::signature_record(&req, &res);
        let rec: serde_json::Value = serde_json::from_str(&rec_json).unwrap();
        assert!(rec.get("final_ark_tx_b64").is_none());

        // Explicit ark_stage = "ark" behaves identically and refuses unsupported stage values
        let mut explicit = req.clone();
        explicit.ark_stage = "ark".into();
        let res_explicit = evaluate_and_sign_dispute(&sk(0x22), &explicit, SPOT, 0, NOW).unwrap();
        assert!(res_explicit.ck_signature_hex.is_empty());

        let mut bad_stage = req;
        bad_stage.ark_stage = "both".into();
        let e = format!(
            "{:#}",
            evaluate_and_sign_dispute(&sk(0x22), &bad_stage, SPOT, 0, NOW).unwrap_err()
        );
        assert!(e.contains("unsupported ark_stage"), "{e}");
    }

    #[test]
    fn rebuilds_arkades_checkpoint_output() {
        let f = fixture();
        let script = |k: &str| ScriptBuf::from_bytes(hex::decode(f[k].as_str().unwrap()).unwrap());
        let out = checkpoint_output_script(
            &script("checkpoint_tapscript_hex"),
            &script("dispute_script_hex"),
        )
        .unwrap();
        assert_eq!(
            hex::encode(out.as_bytes()),
            f["ck_output_script_hex"].as_str().unwrap()
        );
    }

    /// The error of evaluating a changed request.
    fn refused(change: impl FnOnce(&mut DisputeRequest)) -> String {
        let mut req = request();
        change(&mut req);
        format!(
            "{:#}",
            evaluate_and_sign_dispute(&sk(0x22), &req, SPOT, 0, NOW).unwrap_err()
        )
    }

    fn edit_tx(hex_tx: &str, f: impl FnOnce(&mut Transaction)) -> String {
        let mut tx: Transaction = deserialize(&hex::decode(hex_tx).unwrap()).unwrap();
        f(&mut tx);
        hex::encode(kormir::bitcoin::consensus::serialize(&tx))
    }

    #[test]
    fn refuses_what_would_move_the_coin_elsewhere() {
        // the checkpoint sends the coin to another script
        let e = refused(|r| {
            r.raw_ck_tx_hex = edit_tx(&r.raw_ck_tx_hex, |tx| {
                tx.output[0].script_pubkey =
                    ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([7u8; 32]).collect())
            })
        });
        assert!(e.contains("not Arkade's checkpoint"), "{e}");
        // another checkpoint leaf: the output is then not the one the checkpoint pays
        let e = refused(|r| {
            r.checkpoint_tapscript_hex = r.checkpoint_tapscript_hex.replace("9ac20335", "9ac20336")
        });
        assert!(e.contains("checkpoint"), "{e}");
        // not a checkpoint leaf at all
        let e = refused(|r| r.checkpoint_tapscript_hex = "51".into());
        assert!(e.contains("is not `<delay> CSV DROP"), "{e}");
        // the Ark transaction pays the LP's share to the user
        let e = refused(|r| r.raw_tx_hex = edit_tx(&r.raw_tx_hex, |tx| tx.output.swap(0, 1)));
        assert!(e.contains("output[0]"), "{e}");
        // money left over (a fee or a hidden output)
        let e = refused(|r| {
            r.raw_tx_hex = edit_tx(&r.raw_tx_hex, |tx| {
                tx.output[1].value -= Amount::from_sat(1000)
            })
        });
        assert!(e.contains("add up"), "{e}");
        // the Ark transaction spends something other than the checkpoint
        let e = refused(|r| {
            r.raw_tx_hex = edit_tx(&r.raw_tx_hex, |tx| tx.input[0].previous_output.vout = 1)
        });
        assert!(e.contains("does not spend the checkpoint"), "{e}");
    }

    #[test]
    fn refuses_without_the_party_or_at_another_price() {
        let e = refused(|r| r.party_ck_sig_hex = None);
        assert!(e.contains("party_ck_sig_hex is missing"), "{e}");
        let e = refused(|r| r.party_ark_sig_hex = r.party_ck_sig_hex.clone());
        assert!(e.contains("party_ark_sig_hex verification failed"), "{e}");
        // the oracle sees BTC 20% higher: the user's share is too large
        let mut req = request();
        let e = evaluate_and_sign_dispute(&sk(0x22), &req, SPOT * 1.2, 0, NOW).unwrap_err();
        assert!(format!("{e:#}").contains("user payout mismatch"), "{e:#}");
        // an onchain-only (v4) manifest cannot be disputed offchain
        req.manifest_version = 4;
        let e = evaluate_and_sign_dispute(&sk(0x22), &req, SPOT, 0, NOW).unwrap_err();
        assert!(format!("{e:#}").contains("v5"), "{e:#}");
        // an oracle whose key is not in the leaf
        let e = evaluate_and_sign_dispute(&sk(0x99), &request(), SPOT, 0, NOW).unwrap_err();
        assert!(
            format!("{e:#}").contains("does not contain this oracle's key"),
            "{e:#}"
        );
    }

    /// The user (the party of the fixture's leaf) signs both transactions of `req` as they are now.
    fn sign_as_party(req: &mut DisputeRequest) {
        let leaf = ScriptBuf::from_bytes(hex::decode(&req.dispute_script_hex).unwrap());
        let leaf_hash =
            TapLeafHash::from_script(&leaf, kormir::bitcoin::taproot::LeafVersion::TapScript);
        let ck: Transaction = deserialize(&hex::decode(&req.raw_ck_tx_hex).unwrap()).unwrap();
        let ark: Transaction = deserialize(&hex::decode(&req.raw_tx_hex).unwrap()).unwrap();
        let vtxo = TxOut {
            value: Amount::from_sat(req.total_collateral_sats),
            script_pubkey: ScriptBuf::from_bytes(hex::decode(&req.vtxo_pk_script_hex).unwrap()),
        };
        let secp = Secp256k1::new();
        let user = Keypair::from_secret_key(&secp, &sk(0x33));
        let sign = |h: [u8; 32]| {
            hex::encode(
                secp.sign_schnorr_no_aux_rand(&Message::from_digest(h), &user)
                    .as_ref(),
            )
        };
        req.party_ck_sig_hex = Some(sign(tapscript_sighash(&ck, vtxo, leaf_hash).unwrap()));
        req.party_ark_sig_hex = Some(sign(
            tapscript_sighash(&ark, ck.output[0].clone(), leaf_hash).unwrap(),
        ));
        req.ark_sighash_hex = None;
        req.ck_sighash_hex = None;
    }

    #[test]
    fn one_transaction_per_coin_across_onchain_and_offchain() {
        let dir = std::env::temp_dir().join(format!("nostracle-v5-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = crate::storage::FileStorage::open(dir.join("events.json")).unwrap();
        let req = request();
        let first =
            evaluate_and_sign_dispute_locked(&sk(0x22), &req, SPOT, 0, NOW, &storage).unwrap();
        assert!(first.ck_signature_hex.is_empty());
        // the same request again, even at another price: the same transaction, Stage 1 still withholds ck_signature_hex
        let again = evaluate_and_sign_dispute_locked(&sk(0x22), &req, SPOT * 1.2, 0, NOW, &storage)
            .unwrap();
        assert_eq!(again.ark_signature_hex, first.ark_signature_hex);
        assert!(again.ck_signature_hex.is_empty());
        // a different offchain payout for the coin: refused
        let mut other = request();
        other.raw_tx_hex = edit_tx(&other.raw_tx_hex, |tx| {
            tx.output[0].value += Amount::from_sat(10);
            tx.output[1].value -= Amount::from_sat(10);
        });
        sign_as_party(&mut other);
        // (unlocked, this one would be signed: only the lock stops it)
        assert!(evaluate_and_sign_dispute(&sk(0x22), &other, SPOT, 0, NOW).is_ok());
        let e = evaluate_and_sign_dispute_locked(&sk(0x22), &other, SPOT, 0, NOW, &storage)
            .unwrap_err();
        assert!(format!("{e:#}").contains("already signed"), "{e:#}");
        // an onchain dispute of the same coin: refused as well
        let mut onchain = request();
        onchain.dispute_mode = String::new();
        let e = evaluate_and_sign_dispute_locked(&sk(0x22), &onchain, SPOT, 0, NOW, &storage)
            .unwrap_err();
        assert!(!format!("{e:#}").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_shapes() {
        let f = fixture();
        let leaf =
            ScriptBuf::from_bytes(hex::decode(f["dispute_script_hex"].as_str().unwrap()).unwrap());
        let (party, oracles, server, opens_at) = ark_leaf_keys(&leaf).unwrap();
        assert_eq!(opens_at, None);
        assert_eq!(
            hex::encode(party),
            f["manifest"]["user_pubkey_hex"].as_str().unwrap()
        );
        assert_eq!(oracles.len(), 2);
        assert_eq!(
            hex::encode(server),
            f["manifest"]["ark_server_pubkey_hex"].as_str().unwrap()
        );
        // the onchain v4 leaf of the same contract is not an offchain leaf
        let l1 = ScriptBuf::from_bytes(
            hex::decode(f["manifest"]["dispute_script_hex"].as_str().unwrap()).unwrap(),
        );
        assert!(ark_leaf_keys(&l1).is_err());
    }

    #[tokio::test]
    async fn v7_offchain_oracle_fees_fallback_leaf_and_tamper_guards() {
        offchain_oracle_fees_fallback_in_two_stages(7).await;
    }

    /// The bounty terms of v8 change nothing here: an offchain dispute pays no bounty.
    #[tokio::test]
    async fn v8_offchain_dispute_is_signed_in_two_stages_without_a_bounty() {
        offchain_oracle_fees_fallback_in_two_stages(8).await;
    }

    async fn offchain_oracle_fees_fallback_in_two_stages(version: u8) {
        use kormir::bitcoin::blockdata::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY};
        use kormir::bitcoin::blockdata::script::Builder;
        use nostr_sdk::prelude::JsonUtil;

        let f = fixture();
        let dir = std::env::temp_dir().join(format!(
            "nostracle-v{version}-offchain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = crate::storage::FileStorage::open(dir.join("events.json")).unwrap();

        let secp = Secp256k1::new();
        let xhex = |b: u8| -> String {
            let kp = Keypair::from_secret_key(&secp, &sk(b));
            hex::encode(kp.x_only_public_key().0.serialize())
        };
        let oracle_xbytes = |b: u8| -> [u8; 32] {
            Keypair::from_secret_key(&secp, &sk(b))
                .x_only_public_key()
                .0
                .serialize()
        };
        let p2tr = |b: u8| -> ScriptBuf {
            ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect())
        };
        let build_ark_leaf = |party: u8, o1: u8, o2: u8, server_hex: &str| -> ScriptBuf {
            let srv: [u8; 32] = hex::decode(server_hex).unwrap().try_into().unwrap();
            let pb = oracle_xbytes(party);
            let mut ob = [oracle_xbytes(o1), oracle_xbytes(o2)];
            ob.sort();
            Builder::new()
                .push_slice(pb)
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_slice(ob[0])
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_slice(ob[1])
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_slice(srv)
                .push_opcode(OP_CHECKSIG)
                .into_script()
        };

        let server_hex = &xhex(0x55);
        let ck_leaf = ScriptBuf::from_bytes(
            hex::decode(f["checkpoint_tapscript_hex"].as_str().unwrap()).unwrap(),
        );
        let leaf0 = build_ark_leaf(0x33, 0x21, 0x22, server_hex);
        let leaf1 = build_ark_leaf(0x33, 0x22, 0x23, server_hex);
        let leaf_hashes: Vec<String> = [&leaf0, &leaf1]
            .iter()
            .map(|l| {
                TapLeafHash::from_script(l, kormir::bitcoin::taproot::LeafVersion::TapScript)
                    .to_string()
            })
            .collect();

        let opened = 1_795_000_200u64;
        let ends_at = opened + 86_400;
        let slot = opened + 43_200;
        let mut req = request();
        req.manifest_version = version;
        req.ark_server_pubkey_hex = server_hex.clone();
        if version >= 8 {
            req.watchtower_bounty_sats = 1_000;
            req.watchtower_bounty_script_hex = hex::encode(p2tr(0xd1).as_bytes());
            req.watchtower_fee_script_hex = hex::encode(p2tr(0xd2).as_bytes());
            req.watchtower_start_at = opened + 5 * 86_400;
        }
        req.opened_at = opened;
        req.ends_at = ends_at;
        req.dispute_timestamp = slot;
        req.target_slot_epoch = slot;
        req.slot_interval_secs = 600;
        req.oracle_quorum_threshold = 2;
        let mut opks = vec![xhex(0x21), xhex(0x22), xhex(0x23)];
        opks.sort();
        req.oracle_pubkeys_hex = opks;
        req.user_pubkey_hex = xhex(0x33);
        req.lp_pubkey_hex = xhex(0x44);
        req.dispute_leaf_hashes_hex = leaf_hashes;
        req.opening_fee_bps = 10;
        req.fee_payer_role = "user".into();
        req.exit_reserve_sats = 5_000;
        req.oracle_fee_sats = 500;
        req.oracle_payout_scripts = vec![0x21u8, 0x22, 0x23]
            .into_iter()
            .map(|b| crate::dispute::OraclePayoutScript {
                pubkey_hex: xhex(b),
                l1_script_hex: hex::encode(p2tr(0x90 + b).as_bytes()),
                ark_script_hex: hex::encode(p2tr(0xc0 + b).as_bytes()),
            })
            .collect();
        req.wipeout_threshold_bps = 1_000;

        // Re-sign manifest with user (0x33) and lp (0x44).
        let msg = Message::from_digest(compute_manifest_hash(&req));
        let u_kp = Keypair::from_secret_key(&secp, &sk(0x33));
        let l_kp = Keypair::from_secret_key(&secp, &sk(0x44));
        req.user_manifest_sig_hex =
            hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &u_kp).as_ref());
        req.lp_manifest_sig_hex = hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &l_kp).as_ref());

        // Create slot proofs and lock Phase 1 (User 0x33)
        let mk_proof = |b: u8, price: i64| {
            let pdir = dir.join(format!("p-{b}"));
            async move {
                let _ = std::fs::remove_dir_all(&pdir);
                let st = crate::storage::FileStorage::open(pdir.join("events.json")).unwrap();
                let o = kormir::Oracle::from_signing_key(st, sk(b)).unwrap();
                let ev_id = format!("btcusd-{slot}");
                let ann = o
                    .create_numeric_event(ev_id.clone(), 20, false, 0, "USD".into(), slot as u32)
                    .await
                    .unwrap();
                let att = o.sign_numeric_event(ev_id, price).await.unwrap();
                let keys = nostr_sdk::Keys::parse(&hex::encode(sk(b).secret_bytes())).unwrap();
                let ann_ev = crate::nip88::announcement_event(
                    &keys,
                    &ann,
                    &["wss://relay.example".into()],
                    None,
                )
                .unwrap();
                let att_ev =
                    crate::nip88::attestation_event(&keys, &att, "USD", ann_ev.id).unwrap();
                crate::blind::SlotAttestationProof {
                    announcement_event_json: ann_ev.as_json(),
                    attestation_event_json: att_ev.as_json(),
                }
            }
        };
        let p1 = mk_proof(0x21, 100_000).await;
        let p2 = mk_proof(0x22, 100_000).await;
        let p3 = mk_proof(0x23, 100_000).await;

        let exit_req = crate::blind::ExitRequest {
            contract_id: req.contract_id.clone(),
            vtxo_outpoint: req.vtxo_outpoint.clone(),
            currency: req.currency.clone(),
            side: req.side.clone(),
            total_collateral_sats: req.total_collateral_sats,
            notional_fiat: req.notional_fiat,
            opened_at: req.opened_at,
            funding_rate_bps_per_day: req.funding_rate_bps_per_day,
            user_pubkey_hex: req.user_pubkey_hex.clone(),
            lp_pubkey_hex: req.lp_pubkey_hex.clone(),
            user_manifest_sig_hex: req.user_manifest_sig_hex.clone(),
            lp_manifest_sig_hex: req.lp_manifest_sig_hex.clone(),
            vtxo_pk_script_hex: req.vtxo_pk_script_hex.clone(),
            dispute_script_hex: req.dispute_script_hex.clone(),
            user_payout_script_hex: req.user_payout_script_hex.clone(),
            lp_payout_script_hex: req.lp_payout_script_hex.clone(),
            manifest_version: version,
            dispute_leaf_hashes_hex: req.dispute_leaf_hashes_hex.clone(),
            ends_at: req.ends_at,
            user_ark_script_hex: req.user_ark_script_hex.clone(),
            lp_ark_script_hex: req.lp_ark_script_hex.clone(),
            ark_server_pubkey_hex: req.ark_server_pubkey_hex.clone(),
            slot_interval_secs: req.slot_interval_secs,
            oracle_quorum_threshold: req.oracle_quorum_threshold,
            oracle_pubkeys_hex: req.oracle_pubkeys_hex.clone(),
            requester_pubkey_hex: xhex(0x33),
            target_slot_epoch: slot,
            exit_request_sig_hex: {
                let eh = crate::blind::compute_exit_request_hash(
                    &compute_manifest_hash(&req),
                    &xhex(0x33),
                    slot,
                );
                hex::encode(
                    secp.sign_schnorr_no_aux_rand(&Message::from_digest(eh), &u_kp)
                        .as_ref(),
                )
            },
            dispute_mode: "ark".into(),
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
            lock_records: Vec::new(),
        };
        crate::blind::evaluate_and_lock_exit_request(
            &sk(0x22),
            &exit_req,
            opened + 43_000,
            None,
            &storage,
        )
        .unwrap();

        let (u_sats, l_sats, _) =
            crate::dispute::compute_dispute_payouts_v7(&req, 100_000.0, &xhex(0x33), 2, false)
                .unwrap();

        let build_offchain = |leaf: &ScriptBuf,
                              obytes: [u8; 2],
                              oracle_amt: u64,
                              u_val: u64,
                              l_val: u64,
                              proofs: Vec<crate::blind::SlotAttestationProof>|
         -> DisputeRequest {
            let mut r = req.clone();
            r.slot_attestations = proofs;
            r.lock_records = vec![crate::blind::test_lock_record(&exit_req, 0x21)];
            r.dispute_script_hex = hex::encode(leaf.as_bytes());
            let ck_spk = checkpoint_output_script(&ck_leaf, leaf).unwrap();
            r.raw_ck_tx_hex = edit_tx(&r.raw_ck_tx_hex, |tx| {
                tx.output[0].value = Amount::from_sat(r.total_collateral_sats);
                tx.output[0].script_pubkey = ck_spk;
            });
            let ck_tx: Transaction = deserialize(&hex::decode(&r.raw_ck_tx_hex).unwrap()).unwrap();
            let ck_txid = ck_tx.compute_txid();
            let mut sorted = obytes;
            sorted.sort_by_key(|b| xhex(*b));
            let u_ark = ScriptBuf::from_bytes(hex::decode(&r.user_ark_script_hex).unwrap());
            let l_ark = ScriptBuf::from_bytes(hex::decode(&r.lp_ark_script_hex).unwrap());
            r.raw_tx_hex = edit_tx(&r.raw_tx_hex, |tx| {
                tx.input[0].previous_output.txid = ck_txid;
                tx.input[0].previous_output.vout = 0;
                let anchor = tx.output.last().unwrap().clone();
                tx.output = vec![
                    TxOut {
                        value: Amount::from_sat(u_val),
                        script_pubkey: u_ark,
                    },
                    TxOut {
                        value: Amount::from_sat(l_val),
                        script_pubkey: l_ark,
                    },
                ];
                for b in sorted {
                    tx.output.push(TxOut {
                        value: Amount::from_sat(oracle_amt),
                        script_pubkey: p2tr(0xc0 + b),
                    });
                }
                tx.output.push(anchor);
            });
            sign_as_party(&mut r);
            r
        };

        // Negative: tampered oracle script rejected.
        let mut bad_oracle_spk = build_offchain(
            &leaf0,
            [0x21, 0x22],
            500,
            u_sats,
            l_sats,
            vec![p1.clone(), p2.clone(), p3.clone()],
        );
        bad_oracle_spk.raw_tx_hex = edit_tx(&bad_oracle_spk.raw_tx_hex, |tx| {
            tx.output[2].script_pubkey = p2tr(0xff);
        });
        sign_as_party(&mut bad_oracle_spk);
        let err = crate::dispute::evaluate_and_sign_dispute_locked(
            &sk(0x22),
            &bad_oracle_spk,
            0.0,
            0,
            slot + 10,
            &storage,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("oracle fee"), "{err:#}");

        // Positive 1: Sign primary leaf0 (0x21 + 0x22)
        let primary = build_offchain(
            &leaf0,
            [0x21, 0x22],
            500,
            u_sats,
            l_sats,
            vec![p1, p2.clone(), p3.clone()],
        );
        let res1 = crate::dispute::evaluate_and_sign_dispute_locked(
            &sk(0x22),
            &primary,
            0.0,
            0,
            slot + 10,
            &storage,
        )
        .unwrap();
        assert_eq!(res1.user_payout_sats, u_sats);

        // Positive 2: Round-2 fallback leaf1 (0x22 + 0x23) with same payouts succeeds after grace!
        let fallback = build_offchain(&leaf1, [0x22, 0x23], 500, u_sats, l_sats, vec![p2, p3]);
        let res2 = crate::dispute::evaluate_and_sign_dispute_locked(
            &sk(0x22),
            &fallback,
            0.0,
            0,
            slot + 65,
            &storage,
        )
        .unwrap();
        assert_ne!(res2.ark_signature_hex, res1.ark_signature_hex);
        assert_eq!(res2.user_payout_sats, u_sats);

        // Second stage of both: the checkpoint's signature only for the Ark transaction of that very
        // leaf, oracle fees included, once Arkade signed it
        let final_tx = |r: &DisputeRequest, leaf: &ScriptBuf, signers: &[u8]| {
            let ck: Transaction = deserialize(&hex::decode(&r.raw_ck_tx_hex).unwrap()).unwrap();
            let ark_tx: Transaction = deserialize(&hex::decode(&r.raw_tx_hex).unwrap()).unwrap();
            let ck_output0 = ck.output[0].clone();
            let leaf_hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
            let fx = TwoPhaseFixture {
                req: r.clone(),
                o1: sk(0x22),
                o2: sk(0x23),
                server: sk(0x55),
                party: sk(0x33),
                dispute_leaf: leaf.clone(),
                ck_leaf: ck_leaf.clone(),
                ark_sighash: tapscript_sighash(&ark_tx, ck_output0.clone(), leaf_hash).unwrap(),
                ck_output0,
                ark_tx,
            };
            let keys: Vec<SecretKey> = signers.iter().map(|b| sk(*b)).collect();
            let signers: Vec<_> = keys.iter().map(|k| (k, TapSighashType::Default)).collect();
            build_final_ark_psbt_b64(&fx, &signers, true)
        };
        let finish = |r: &DisputeRequest, b64: String| {
            let mut r = r.clone();
            r.ark_stage = "checkpoint".into();
            r.final_ark_tx_b64 = b64;
            crate::dispute::evaluate_and_sign_dispute_locked(
                &sk(0x22),
                &r,
                0.0,
                0,
                slot + 70,
                &storage,
            )
        };
        for (r, leaf, first, oracles) in [
            (&primary, &leaf0, &res1, [0x21, 0x22]),
            (&fallback, &leaf1, &res2, [0x22, 0x23]),
        ] {
            assert!(first.ck_signature_hex.is_empty());
            let [a, b] = oracles;
            let e = finish(r, final_tx(r, leaf, &[0x33, a, b])).unwrap_err();
            assert!(format!("{e:#}").contains("lacks server signature"), "{e:#}");
            let done = finish(r, final_tx(r, leaf, &[0x33, a, b, 0x55])).unwrap();
            assert_eq!(done.ark_signature_hex, first.ark_signature_hex);
            assert!(!done.ck_signature_hex.is_empty());
            assert_eq!(done.bounty_sats, 0);
        }
        // the transaction of one leaf does not release the checkpoint of the other
        let other = final_tx(&primary, &leaf0, &[0x33, 0x21, 0x22, 0x55]);
        let e = finish(&fallback, other).unwrap_err();
        assert!(
            format!("{e:#}").contains("does not match expected"),
            "{e:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct TwoPhaseFixture {
        req: DisputeRequest,
        o1: SecretKey,
        o2: SecretKey,
        server: SecretKey,
        party: SecretKey,
        dispute_leaf: ScriptBuf,
        ck_leaf: ScriptBuf,
        ck_output0: TxOut,
        ark_tx: Transaction,
        ark_sighash: [u8; 32],
    }

    fn build_two_phase_fixture() -> TwoPhaseFixture {
        use kormir::bitcoin::blockdata::script::Builder;
        use kormir::bitcoin::taproot::ControlBlock;
        use kormir::bitcoin::Sequence;

        let party = sk(0x33);
        let lp = sk(0x44);
        let o1 = sk(0x22);
        let o2 = sk(0x66);
        let server = sk(0x55);
        let xof = |k: &SecretKey| oracle_xonly(k);

        let dispute_leaf = Builder::new()
            .push_x_only_key(&xof(&party))
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&xof(&o1))
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&xof(&o2))
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&xof(&server))
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let ck_leaf = Builder::new()
            .push_int(0x40_0002)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&xof(&server))
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let secp = Secp256k1::new();
        let internal = XOnlyPublicKey::from_str(NUMS_INTERNAL_KEY_HEX).unwrap();
        let vtxo_spend = TaprootBuilder::new()
            .add_leaf(0, dispute_leaf.clone())
            .unwrap()
            .finalize(&secp, internal)
            .unwrap();
        let vtxo_spk =
            ScriptBuf::new_p2tr(&secp, vtxo_spend.internal_key(), vtxo_spend.merkle_root());

        let total = 333_334u64;
        let user_sats = 100_050u64;
        let lp_sats = total - user_sats;
        let user_ark = ScriptBuf::from_bytes(
            hex::decode("5120da962d821fa18ba6bb39a49fc5b40b767bd68a6718d298e480b27faf5ebd85c1")
                .unwrap(),
        );
        let lp_ark = ScriptBuf::from_bytes(
            hex::decode("512099dcfa545038cc2c3ca601c668411085c928192a1d7735e9037f7b8aac6e2e39")
                .unwrap(),
        );
        let ck_spk = checkpoint_output_script(&ck_leaf, &dispute_leaf).unwrap();
        let ck_output0 = TxOut {
            value: Amount::from_sat(total),
            script_pubkey: ck_spk,
        };
        let p2a = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(P2A_SCRIPT.to_vec()),
        };
        let outpoint_str = format!("{}:0", "ab".repeat(32));
        let ck_tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![kormir::bitcoin::TxIn {
                previous_output: OutPoint::from_str(&outpoint_str).unwrap(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: kormir::bitcoin::Witness::new(),
            }],
            output: vec![ck_output0.clone(), p2a.clone()],
        };
        let ark_tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![kormir::bitcoin::TxIn {
                previous_output: OutPoint::new(ck_tx.compute_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: kormir::bitcoin::Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(user_sats),
                    script_pubkey: user_ark.clone(),
                },
                TxOut {
                    value: Amount::from_sat(lp_sats),
                    script_pubkey: lp_ark.clone(),
                },
                p2a,
            ],
        };

        let leaf_hash = TapLeafHash::from_script(&dispute_leaf, LeafVersion::TapScript);
        let ck_sighash = tapscript_sighash(
            &ck_tx,
            TxOut {
                value: Amount::from_sat(total),
                script_pubkey: vtxo_spk.clone(),
            },
            leaf_hash,
        )
        .unwrap();
        let ark_sighash = tapscript_sighash(&ark_tx, ck_output0.clone(), leaf_hash).unwrap();
        let party_kp = Keypair::from_secret_key(&secp, &party);
        let lp_kp = Keypair::from_secret_key(&secp, &lp);

        let mut req = request();
        req.vtxo_outpoint = outpoint_str;
        req.vtxo_pk_script_hex = hex::encode(vtxo_spk.as_bytes());
        req.dispute_script_hex = hex::encode(dispute_leaf.as_bytes());
        req.dispute_leaf_hashes_hex = vec![leaf_hash.to_string()];
        req.checkpoint_tapscript_hex = hex::encode(ck_leaf.as_bytes());
        req.raw_ck_tx_hex = hex::encode(kormir::bitcoin::consensus::serialize(&ck_tx));
        req.raw_tx_hex = hex::encode(kormir::bitcoin::consensus::serialize(&ark_tx));
        req.ark_sighash_hex = Some(hex::encode(ark_sighash));
        req.ck_sighash_hex = Some(hex::encode(ck_sighash));
        req.party_ark_sig_hex = Some(hex::encode(
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(ark_sighash), &party_kp)
                .as_ref(),
        ));
        req.party_ck_sig_hex = Some(hex::encode(
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(ck_sighash), &party_kp)
                .as_ref(),
        ));
        let mhash = Message::from_digest(compute_manifest_hash(&req));
        req.user_manifest_sig_hex =
            hex::encode(secp.sign_schnorr_no_aux_rand(&mhash, &party_kp).as_ref());
        req.lp_manifest_sig_hex =
            hex::encode(secp.sign_schnorr_no_aux_rand(&mhash, &lp_kp).as_ref());

        // Verify ControlBlock is constructible (used in helper below)
        let _cb: Option<ControlBlock> = None;

        TwoPhaseFixture {
            req,
            o1,
            o2,
            server,
            party,
            dispute_leaf,
            ck_leaf,
            ck_output0,
            ark_tx,
            ark_sighash,
        }
    }

    fn build_final_ark_psbt_b64(
        fx: &TwoPhaseFixture,
        signers: &[(&SecretKey, TapSighashType)],
        include_tap_script: bool,
    ) -> String {
        let secp = Secp256k1::new();
        let internal = XOnlyPublicKey::from_str(NUMS_INTERNAL_KEY_HEX).unwrap();
        let ck_spend = TaprootBuilder::new()
            .add_leaf(1, fx.ck_leaf.clone())
            .unwrap()
            .add_leaf(1, fx.dispute_leaf.clone())
            .unwrap()
            .finalize(&secp, internal)
            .unwrap();
        let cb = ck_spend
            .control_block(&(fx.dispute_leaf.clone(), LeafVersion::TapScript))
            .unwrap();
        let leaf_hash = TapLeafHash::from_script(&fx.dispute_leaf, LeafVersion::TapScript);

        let mut psbt = Psbt::from_unsigned_tx(fx.ark_tx.clone()).unwrap();
        psbt.inputs[0].witness_utxo = Some(fx.ck_output0.clone());
        if include_tap_script {
            psbt.inputs[0]
                .tap_scripts
                .insert(cb, (fx.dispute_leaf.clone(), LeafVersion::TapScript));
        }
        let msg = Message::from_digest(fx.ark_sighash);
        for (key, sighash_type) in signers {
            let kp = Keypair::from_secret_key(&secp, key);
            let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
            psbt.inputs[0].tap_script_sigs.insert(
                (oracle_xonly(key), leaf_hash),
                kormir::bitcoin::taproot::Signature {
                    signature: sig,
                    sighash_type: *sighash_type,
                },
            );
        }
        base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
    }

    /// Draft 5, P8: an Ark lock is stored at stage 1, the release of its checkpoint only through
    /// `note_checkpoint_released` (once it is published), and an L1 lock never completes an Ark
    /// payout.
    #[test]
    fn ark_stage_one_is_stored_and_the_release_only_when_published() {
        use crate::dispute::{
            is_ark_stage_one, note_checkpoint_released, note_checkpoint_withheld,
        };
        let fx = build_two_phase_fixture();
        let dir = std::env::temp_dir().join(format!("nostracle-stage1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = crate::storage::FileStorage::open(dir.join("events.json")).unwrap();
        let op = fx.req.vtxo_outpoint.clone();
        let lock = || storage.get_dispute_lock(&op).unwrap();

        let mut stage1_req = fx.req.clone();
        stage1_req.ark_stage = "ark".into();
        let res1 =
            evaluate_and_sign_dispute_locked(&fx.o1, &stage1_req, SPOT, 0, NOW, &storage).unwrap();
        assert!(res1.ark_stage_one);
        assert!(is_ark_stage_one(&lock()));

        // Stage 2 releases the checkpoint signature, but does not store the release itself.
        let mut stage2_req = fx.req.clone();
        stage2_req.ark_stage = "checkpoint".into();
        stage2_req.final_ark_tx_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
                (&fx.server, TapSighashType::Default),
            ],
            true,
        );
        let res2 =
            evaluate_and_sign_dispute_locked(&fx.o1, &stage2_req, SPOT, 0, NOW, &storage).unwrap();
        assert!(!res2.ck_signature_hex.is_empty());
        assert!(is_ark_stage_one(&lock()));

        // Stored before publishing; undone when publishing fails; a second store is no move.
        assert!(note_checkpoint_released(&storage, &op, &res2).unwrap());
        assert!(!is_ark_stage_one(&lock()));
        note_checkpoint_withheld(&storage, &op, &res2).unwrap();
        assert!(is_ark_stage_one(&lock()));
        assert!(note_checkpoint_released(&storage, &op, &res2).unwrap());
        assert!(!note_checkpoint_released(&storage, &op, &res2).unwrap());
        assert_eq!(lock().ck_signature_hex, res2.ck_signature_hex);

        // A release for a v7 Round-2 fallback leaf has another Ark txid; it still ends stage 1.
        let fb_store = crate::storage::FileStorage::open(dir.join("fallback.json")).unwrap();
        fb_store.record_dispute_lock(&op, res1.clone()).unwrap();
        let mut fallback = res2.clone();
        fallback.txid_hex = "cd".repeat(32);
        assert!(note_checkpoint_released(&fb_store, &op, &fallback).unwrap());
        let fb_lock = fb_store.get_dispute_lock(&op).unwrap();
        assert!(!is_ark_stage_one(&fb_lock));
        assert_eq!(fb_lock.txid_hex, fallback.txid_hex);
        note_checkpoint_withheld(&fb_store, &op, &fallback).unwrap();
        assert!(is_ark_stage_one(&fb_store.get_dispute_lock(&op).unwrap()));

        // A coin bound to an onchain payout never gets an Ark payout.
        let l1_store = crate::storage::FileStorage::open(dir.join("l1.json")).unwrap();
        let mut l1_lock = res1.clone();
        l1_lock.ark_signature_hex.clear();
        l1_lock.ark_stage_one = false;
        l1_lock.txid_hex = "ab".repeat(32);
        l1_store.record_dispute_lock(&op, l1_lock).unwrap();
        let err = evaluate_and_sign_dispute_locked(&fx.o1, &stage1_req, SPOT, 0, NOW, &l1_store)
            .unwrap_err();
        assert!(format!("{err:#}").contains("no Ark payout"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_phase_checkpoint_stage_verifies_final_ark_tx_and_releases_ck_sig() {
        let fx = build_two_phase_fixture();
        let dir = std::env::temp_dir().join(format!("nostracle-v5-2phase-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = crate::storage::FileStorage::open(dir.join("events.json")).unwrap();

        // Phase 2a: Stage 1 ("ark") locks outpoint and withholds ck_signature_hex
        let mut stage1_req = fx.req.clone();
        stage1_req.ark_stage = "ark".into();
        let res1 =
            evaluate_and_sign_dispute_locked(&fx.o1, &stage1_req, SPOT, 0, NOW, &storage).unwrap();
        assert!(!res1.ark_signature_hex.is_empty());
        assert!(res1.ck_signature_hex.is_empty());

        // Phase 2b: Stage 2 ("checkpoint") with full server-signed final_ark_tx_b64 releases ck_signature_hex
        let final_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
                (&fx.server, TapSighashType::Default),
            ],
            true,
        );
        let mut stage2_req = fx.req.clone();
        stage2_req.ark_stage = "checkpoint".into();
        stage2_req.final_ark_tx_b64 = final_b64.clone();
        let res2 =
            evaluate_and_sign_dispute_locked(&fx.o1, &stage2_req, SPOT, 0, NOW, &storage).unwrap();
        assert_eq!(res2.ark_signature_hex, res1.ark_signature_hex);
        assert!(!res2.ck_signature_hex.is_empty());

        // Verify ck_signature_hex against ck_sighash_hex
        let secp = Secp256k1::verification_only();
        let ck_sig = SchnorrSig::from_slice(&hex::decode(&res2.ck_signature_hex).unwrap()).unwrap();
        let ck_msg = Message::from_digest(
            <[u8; 32]>::try_from(hex::decode(&res2.ck_sighash_hex).unwrap()).unwrap(),
        );
        secp.verify_schnorr(&ck_sig, &ck_msg, &oracle_xonly(&fx.o1))
            .unwrap();

        // Kind:8881 record carries final_ark_tx_b64 in Stage 2
        let (_outpoint, rec_json) = crate::dispute::signature_record(&stage2_req, &res2);
        let rec: serde_json::Value = serde_json::from_str(&rec_json).unwrap();
        assert_eq!(rec["final_ark_tx_b64"].as_str(), Some(final_b64.as_str()));
        assert_eq!(
            rec["ck_signature_hex"].as_str(),
            Some(res2.ck_signature_hex.as_str())
        );

        // Replaying Stage 1 after Stage 2 still withholds ck_signature_hex
        let replay1 =
            evaluate_and_sign_dispute_locked(&fx.o1, &stage1_req, SPOT, 0, NOW, &storage).unwrap();
        assert!(replay1.ck_signature_hex.is_empty());

        // Stage 2 with a different ark txid is still rejected by the single-sign lock
        let mut cherry = stage2_req;
        cherry.raw_tx_hex = edit_tx(&cherry.raw_tx_hex, |tx| {
            tx.output[0].value += Amount::from_sat(10);
            tx.output[1].value -= Amount::from_sat(10);
        });
        cherry.ark_sighash_hex = None;
        cherry.ck_sighash_hex = None;
        let cherry_ark: Transaction =
            deserialize(&hex::decode(&cherry.raw_tx_hex).unwrap()).unwrap();
        let cherry_sh = tapscript_sighash(
            &cherry_ark,
            fx.ck_output0.clone(),
            TapLeafHash::from_script(&fx.dispute_leaf, LeafVersion::TapScript),
        )
        .unwrap();
        let party_kp = Keypair::from_secret_key(&Secp256k1::new(), &fx.party);
        cherry.party_ark_sig_hex = Some(hex::encode(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(cherry_sh), &party_kp)
                .as_ref(),
        ));
        let err = format!(
            "{:#}",
            evaluate_and_sign_dispute_locked(&fx.o1, &cherry, SPOT, 0, NOW, &storage).unwrap_err()
        );
        assert!(err.contains("already signed"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_invalid_checkpoint_stage_final_ark_tx_psbt() {
        let fx = build_two_phase_fixture();
        let eval_ckpt = |req: &DisputeRequest| -> String {
            format!(
                "{:#}",
                evaluate_and_sign_dispute(&fx.o1, req, SPOT, 0, NOW).unwrap_err()
            )
        };

        // 1. Missing final_ark_tx_b64
        let mut r1 = fx.req.clone();
        r1.ark_stage = "checkpoint".into();
        let e1 = eval_ckpt(&r1);
        assert!(e1.contains("final_ark_tx_b64 is required"), "{e1}");

        // 2. Missing server signature
        let mut r2 = r1.clone();
        r2.final_ark_tx_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
            ],
            true,
        );
        let e2 = eval_ckpt(&r2);
        assert!(e2.contains("lacks server signature"), "{e2}");

        // 3. Forged server signature (signed with wrong secret key placed under server pubkey)
        let mut forged_psbt = Psbt::deserialize(
            &base64::engine::general_purpose::STANDARD
                .decode(&r2.final_ark_tx_b64)
                .unwrap(),
        )
        .unwrap();
        let leaf_hash = TapLeafHash::from_script(&fx.dispute_leaf, LeafVersion::TapScript);
        let secp = Secp256k1::new();
        let wrong_kp = Keypair::from_secret_key(&secp, &sk(0x99));
        let forged_sig =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(fx.ark_sighash), &wrong_kp);
        forged_psbt.inputs[0].tap_script_sigs.insert(
            (oracle_xonly(&fx.server), leaf_hash),
            kormir::bitcoin::taproot::Signature {
                signature: forged_sig,
                sighash_type: TapSighashType::Default,
            },
        );
        let mut r3 = r1.clone();
        r3.final_ark_tx_b64 =
            base64::engine::general_purpose::STANDARD.encode(forged_psbt.serialize());
        let e3 = eval_ckpt(&r3);
        assert!(e3.contains("server signature verification failed"), "{e3}");

        // 4. Missing peer oracle signature
        let mut r4 = r1.clone();
        r4.final_ark_tx_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.server, TapSighashType::Default),
            ],
            true,
        );
        let e4 = eval_ckpt(&r4);
        assert!(e4.contains("lacks oracle signature"), "{e4}");

        // 5. Non-DEFAULT sighash type on server signature
        let mut r5 = r1.clone();
        r5.final_ark_tx_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
                (&fx.server, TapSighashType::AllPlusAnyoneCanPay),
            ],
            true,
        );
        let e5 = eval_ckpt(&r5);
        assert!(e5.contains("SigHash::DEFAULT"), "{e5}");

        // 6. Tampered witness_utxo inside PSBT
        let valid_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
                (&fx.server, TapSighashType::Default),
            ],
            true,
        );
        let mut bad_w = Psbt::deserialize(
            &base64::engine::general_purpose::STANDARD
                .decode(&valid_b64)
                .unwrap(),
        )
        .unwrap();
        bad_w.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(999_999);
        let mut r6 = r1.clone();
        r6.final_ark_tx_b64 = base64::engine::general_purpose::STANDARD.encode(bad_w.serialize());
        let e6 = eval_ckpt(&r6);
        assert!(e6.contains("witness_utxo does not match"), "{e6}");

        // 7. Wrong unsigned txid in PSBT (redirected output)
        let mut bad_tx = fx.ark_tx.clone();
        bad_tx.output[0].value -= Amount::from_sat(500);
        bad_tx.output[1].value += Amount::from_sat(500);
        let bad_psbt = Psbt::from_unsigned_tx(bad_tx).unwrap();
        let mut r7 = r1.clone();
        r7.final_ark_tx_b64 =
            base64::engine::general_purpose::STANDARD.encode(bad_psbt.serialize());
        let e7 = eval_ckpt(&r7);
        assert!(e7.contains("does not match expected"), "{e7}");

        // 8. Missing tap_scripts control block
        let mut r8 = r1;
        r8.final_ark_tx_b64 = build_final_ark_psbt_b64(
            &fx,
            &[
                (&fx.party, TapSighashType::Default),
                (&fx.o1, TapSighashType::Default),
                (&fx.o2, TapSighashType::Default),
                (&fx.server, TapSighashType::Default),
            ],
            false,
        );
        let e8 = eval_ckpt(&r8);
        assert!(e8.contains("tap_scripts control block"), "{e8}");
    }
}
