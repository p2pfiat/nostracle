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
    check_dispute_leaf, check_exact_payout, compute_dispute_payouts, oracle_xonly, sign_sighash,
    DisputeRequest, DisputeResponse, MAX_SPOT_DRIFT_RATIO, PAYOUT_TOLERANCE_SATS,
};
use anyhow::{bail, ensure, Context, Result};
use kormir::bitcoin::absolute::LockTime;
use kormir::bitcoin::consensus::deserialize;
use kormir::bitcoin::hashes::Hash;
use kormir::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP};
use kormir::bitcoin::script::Instruction;
use kormir::bitcoin::secp256k1::schnorr::Signature as SchnorrSig;
use kormir::bitcoin::secp256k1::{Message, Secp256k1, SecretKey, XOnlyPublicKey};
use kormir::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use kormir::bitcoin::taproot::{TapLeafHash, TaprootBuilder};
use kormir::bitcoin::transaction::Version;
use kormir::bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use std::str::FromStr;

/// The request asks for an offchain (Arkade) dispute.
pub const ARK_MODE: &str = "ark";
/// Pay-to-anchor (`OP_1 <0x4e73>`): the zero-value output every Arkade transaction ends with.
const P2A_SCRIPT: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
/// BIP-341 NUMS point Arkade uses as the internal key of every VTXO and checkpoint script.
const NUMS_INTERNAL_KEY_HEX: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// The keys of an offchain dispute leaf, in script order: (party, oracles, server).
pub type ArkLeafKeys = ([u8; 32], Vec<[u8; 32]>, [u8; 32]);

pub fn is_ark(req: &DisputeRequest) -> bool {
    req.dispute_mode.trim().eq_ignore_ascii_case(ARK_MODE)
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
/// oracles.
pub fn ark_leaf_keys(script: &ScriptBuf) -> Result<ArkLeafKeys> {
    let ins = instructions(script)?;
    let not_ark = || anyhow::anyhow!("dispute leaf is not a v5 offchain leaf");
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
    Ok((party, keys, server))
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
}

/// Every check of an offchain dispute but the price: the manifest's v5 fields, the leaf, who asks,
/// the shape of both transactions, and the party's signatures on both. Call after the manifest
/// signatures are verified.
pub fn check_ark_dispute(
    req: &DisputeRequest,
    oracle: &XOnlyPublicKey,
    now: u64,
) -> Result<ArkDispute> {
    ensure!(
        matches!(req.manifest_version, 5 | 6),
        "an offchain dispute needs a v5 or v6 manifest"
    );
    ensure!(req.bounty_sats == 0, "an offchain dispute pays no bounty");
    ensure!(
        req.miner_fee_sats == 0,
        "an offchain dispute pays no miner fee"
    );

    // the leaf: committed, with this oracle's key, the server of the manifest last
    let leaf_hash = check_dispute_leaf(req, oracle)?;
    let leaf = hex_script("dispute_script_hex", &req.dispute_script_hex)?;
    let (party, _oracles, server) = ark_leaf_keys(&leaf)?;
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
        ck.lock_time == LockTime::ZERO,
        "the checkpoint must have no lock time"
    );
    ensure!(
        ck.input.len() == 1,
        "the checkpoint must have exactly 1 input"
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
        ark.lock_time == LockTime::ZERO,
        "the Ark transaction must have no lock time"
    );
    ensure!(
        ark.input.len() == 1,
        "the Ark transaction must have exactly 1 input"
    );
    ensure!(
        ark.input[0].previous_output == OutPoint::new(ck.compute_txid(), 0),
        "the Ark transaction does not spend the checkpoint"
    );
    ensure!(
        ark.output.len() == 3,
        "the Ark transaction must have 3 outputs (got {})",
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
    ensure!(
        is_anchor(&ark.output[2]),
        "Ark output[2] is not a zero-value P2A anchor"
    );
    let user_sats = ark.output[0].value.to_sat();
    let lp_sats = ark.output[1].value.to_sat();
    ensure!(
        user_sats.checked_add(lp_sats) == Some(req.total_collateral_sats),
        "the payouts ({user_sats} + {lp_sats}) must add up to the coin ({})",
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

/// Sign both transactions of a checked dispute. `base` carries the price fields of the response.
fn sign_both(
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
    // `sign_sighash` also compares `sighash_hex`, which an offchain request leaves empty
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
        ..base
    })
}

/// First signature (v5): every check, the price included (±1% band), then both signatures.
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
    };
    sign_both(oracle_sk, req, &d, base)
}

/// First signature (v6 Blind Oracle): exact slot price (±1 sat rounding, zero 1% band), then both sigs.
pub fn evaluate_and_sign_exact(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    exact_spot_price: f64,
    now: u64,
) -> Result<DisputeResponse> {
    let d = check_ark_dispute(req, &oracle_xonly(oracle_sk), now)?;
    let accrued_fiat = check_exact_payout(req, d.user_sats, exact_spot_price)?;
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
    };
    sign_both(oracle_sk, req, &d, base)
}

/// The coin is locked to an earlier signature: only the same Ark transaction (which also fixes the
/// checkpoint) is signed again, for any committed leaf with this oracle's key, without re-pricing.
pub fn resign_locked(
    oracle_sk: &SecretKey,
    req: &DisputeRequest,
    existing: DisputeResponse,
    now: u64,
) -> Result<DisputeResponse> {
    let d = check_ark_dispute(req, &oracle_xonly(oracle_sk), now)?;
    ensure!(
        existing.txid_hex == d.ark_txid,
        "vtxo_outpoint {} already signed for dispute tx {} (sighash {}); single-sign lock prevents cherry-picking",
        req.vtxo_outpoint,
        if existing.txid_hex.is_empty() { "(pre-v2 lock)" } else { existing.txid_hex.as_str() },
        existing.sighash_hex
    );
    sign_both(oracle_sk, req, &d, existing)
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
        // the LP's manifest signature from JavaScript verifies: both compute the same v5 hash
        let res = evaluate_and_sign_dispute(&sk(0x22), &req, SPOT, 0, NOW).unwrap();
        assert_eq!(res.sighash_hex, f["ark_sighash_hex"].as_str().unwrap());
        assert_eq!(res.ck_sighash_hex, f["ck_sighash_hex"].as_str().unwrap());
        assert_eq!(res.signature_hex, res.ark_signature_hex);
        assert_eq!(res.user_payout_sats, f["user_sats"].as_u64().unwrap());
        assert_eq!(res.lp_payout_sats, f["lp_sats"].as_u64().unwrap());
        let secp = Secp256k1::verification_only();
        let oracle = oracle_xonly(&sk(0x22));
        for (sig, hash) in [
            (&res.ark_signature_hex, &res.sighash_hex),
            (&res.ck_signature_hex, &res.ck_sighash_hex),
        ] {
            let sig = SchnorrSig::from_slice(&hex::decode(sig).unwrap()).unwrap();
            let msg =
                Message::from_digest(<[u8; 32]>::try_from(hex::decode(hash).unwrap()).unwrap());
            secp.verify_schnorr(&sig, &msg, &oracle).unwrap();
        }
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
        // the same request again, even at another price: the same transaction, signed again
        let again = evaluate_and_sign_dispute_locked(&sk(0x22), &req, SPOT * 1.2, 0, NOW, &storage)
            .unwrap();
        assert_eq!(again.ck_signature_hex, first.ck_signature_hex);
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
        let (party, oracles, server) = ark_leaf_keys(&leaf).unwrap();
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
}
