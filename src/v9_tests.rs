//! Manifest v9, against the transactions the p2pFiat app and LP really build
//! (`tests/data/v9-long-lock.json`): the long side is locked for the term, the short never.
//!
//! In the file the short asks for a slot ten days into a term of 28 days. Both sides then hold a
//! transaction for that slot with the same payouts, onchain and offchain. User 0x33, LP 0x44,
//! Nostracles 0x21 to 0x23.

use crate::blind::tests::{make_slot_proof, sk, xhex};
use crate::blind::{
    compute_exit_request_hash, evaluate_and_lock_exit_request, lock_holders, test_lock_record,
    ExitRequest,
};
use crate::dispute::{
    compute_manifest_hash, evaluate_and_sign_dispute_locked, is_first_signature, DisputeRequest,
};
use crate::price::Fiat;
use crate::storage::FileStorage;
use kormir::bitcoin::absolute::LockTime;
use kormir::bitcoin::consensus::{deserialize, serialize};
use kormir::bitcoin::hashes::Hash;
use kormir::bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use kormir::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use kormir::bitcoin::taproot::{LeafVersion, TapLeafHash};
use kormir::bitcoin::{Amount, ScriptBuf, Sequence, Transaction, TxOut};
use serde_json::Value;

const DATA: &str = include_str!("../tests/data/v9-long-lock.json");

fn sign(b: u8, digest: [u8; 32]) -> String {
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &sk(b));
    hex::encode(
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &kp)
            .as_ref(),
    )
}

struct Case {
    slot: u64,
    manifest: Value,
    requests: Value,
    /// The secret key bytes of the two sides.
    long: u8,
    short: u8,
    ends_at: u64,
}

fn cases() -> Vec<Case> {
    let d: Value = serde_json::from_str(DATA).unwrap();
    let slot = d["slot"].as_u64().unwrap();
    let cases: Vec<Case> = d["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let user_long = c["side"] == "long";
            Case {
                slot,
                manifest: c["manifest"].clone(),
                requests: c["requests"].clone(),
                long: if user_long { 0x33 } else { 0x44 },
                short: if user_long { 0x44 } else { 0x33 },
                ends_at: c["manifest"]["ends_at"].as_u64().unwrap(),
            }
        })
        .collect();
    // user long and user short, without and with a fee for the Nostracles
    assert_eq!(cases.len(), 4);
    cases
}

impl Case {
    /// `who` asks for a price at `slot`.
    fn exit(&self, who: u8, slot: u64) -> ExitRequest {
        let mut v = self.manifest.clone();
        let o = v.as_object_mut().unwrap();
        o.insert("requester_pubkey_hex".into(), xhex(who).into());
        o.insert("target_slot_epoch".into(), slot.into());
        o.insert("exit_request_sig_hex".into(), "".into());
        let mut req: ExitRequest = serde_json::from_value(v).unwrap();
        let hash = compute_manifest_hash(&self.request("short_ark", &[]));
        req.exit_request_sig_hex = sign(who, compute_exit_request_hash(&hash, &xhex(who), slot));
        req
    }

    /// One of the transactions the app or LP asks a signature for.
    fn request(&self, name: &str, proofs: &[crate::blind::SlotAttestationProof]) -> DisputeRequest {
        let mut r: DisputeRequest = serde_json::from_value(self.requests[name].clone()).unwrap();
        r.slot_attestations = proofs.to_vec();
        if !proofs.is_empty() {
            r.lock_records = vec![test_lock_record(&self.exit(self.short, self.slot), 0x22)];
        }
        r
    }
}

async fn proofs(slot: u64) -> Vec<crate::blind::SlotAttestationProof> {
    let mut out = vec![];
    for b in [0x21, 0x22, 0x23] {
        out.push(make_slot_proof(b, Fiat::Usd, slot, 60_000).await);
    }
    out
}

fn edit(raw: &str, f: impl FnOnce(&mut Transaction)) -> String {
    let mut tx: Transaction = deserialize(&hex::decode(raw).unwrap()).unwrap();
    f(&mut tx);
    hex::encode(serialize(&tx))
}

/// Sign a changed onchain request again as the party of its leaf.
fn resign_l1(r: &mut DisputeRequest, who: u8) {
    let tx: Transaction = deserialize(&hex::decode(&r.raw_tx_hex).unwrap()).unwrap();
    let leaf = ScriptBuf::from_bytes(hex::decode(&r.dispute_script_hex).unwrap());
    let prev = TxOut {
        value: Amount::from_sat(r.total_collateral_sats),
        script_pubkey: ScriptBuf::from_bytes(hex::decode(&r.vtxo_pk_script_hex).unwrap()),
    };
    let sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prev]),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap()
        .to_byte_array();
    r.sighash_hex = None;
    r.party_sig_hex = Some(sign(who, sighash));
}

fn err<T: std::fmt::Debug>(r: anyhow::Result<T>) -> String {
    format!("{:#}", r.unwrap_err())
}

#[test]
fn only_the_short_gets_a_price_during_the_term() {
    for c in cases() {
        let dir = tempfile::tempdir().unwrap();
        let st = FileStorage::open(dir.path().join("events.json")).unwrap();
        // no exception for the long: not close to the coin's expiry, not with the locks of peers
        for expires in [None, Some(c.slot + 3_600), Some(c.slot + 20 * 86_400)] {
            let mut long = c.exit(c.long, c.slot);
            let ask = |r: &ExitRequest| {
                evaluate_and_lock_exit_request(&sk(0x21), r, c.slot - 300, expires, &st)
            };
            assert!(err(ask(&long)).contains("the long side is locked until"));
            long.lock_records = vec![test_lock_record(&long, 0x22), test_lock_record(&long, 0x23)];
            assert!(err(ask(&long)).contains("the long side is locked until"));
        }
        // the last slot before the end is too early too; the first one after it is not
        let first = c.ends_at.div_ceil(600) * 600;
        let before = c.exit(c.long, first - 600);
        let e = err(evaluate_and_lock_exit_request(
            &sk(0x21),
            &before,
            first - 900,
            None,
            &st,
        ));
        assert!(e.contains("the long side is locked until"), "{e}");
        let lock = evaluate_and_lock_exit_request(
            &sk(0x21),
            &c.exit(c.long, first),
            first - 300,
            None,
            &st,
        )
        .unwrap();
        assert_eq!(lock.target_slot_epoch, first);

        let st = FileStorage::open(dir.path().join("short.json")).unwrap();
        evaluate_and_lock_exit_request(
            &sk(0x21),
            &c.exit(c.short, c.slot),
            c.slot - 300,
            None,
            &st,
        )
        .unwrap();
    }
}

/// A Nostracle that colludes with the long can publish a lock for it, with the long's own signature.
/// It counts for nothing during the term, so it cannot move or block the short's exit either.
#[test]
fn a_peers_early_lock_for_the_long_does_not_count() {
    for c in cases() {
        let holders = |r: &ExitRequest| {
            let view = c.request("short_ark", &[]);
            lock_holders(&view, &xhex(0x21), &[test_lock_record(r, 0x22)])
        };
        let first = c.ends_at.div_ceil(600) * 600;
        assert!(holders(&c.exit(c.long, c.slot)).is_empty());
        assert!(holders(&c.exit(c.long, first - 600)).is_empty());
        assert_eq!(holders(&c.exit(c.long, first)).len(), 1);
        assert_eq!(holders(&c.exit(c.short, c.slot)).len(), 1);
    }
}

#[tokio::test]
async fn the_longs_transaction_is_signed_only_after_the_term() {
    for c in cases() {
        let proofs = proofs(c.slot).await;
        for mode in ["ark", "l1"] {
            let dir = tempfile::tempdir().unwrap();
            let st = FileStorage::open(dir.path().join("events.json")).unwrap();
            let exit = c.exit(c.short, c.slot);
            evaluate_and_lock_exit_request(&sk(0x21), &exit, c.slot - 300, None, &st).unwrap();
            let sign_at = |r: &DisputeRequest, now: u64| {
                evaluate_and_sign_dispute_locked(&sk(0x21), r, 0.0, 0, now, &st)
            };
            let short = c.request(&format!("short_{mode}"), &proofs);
            let long = c.request(&format!("long_{mode}"), &proofs);

            // whether it would be the first signature of the coin, or the short's is there already
            let early = |now| {
                for e in [
                    err(sign_at(&long, now)),
                    err(is_first_signature(&sk(0x21), &long, now, &st).map(|_| ())),
                ] {
                    // once the short's payout is signed, that alone refuses it too
                    assert!(e.contains("the long side is locked until"), "{mode}: {e}");
                }
            };
            early(c.slot + 10);
            let first = sign_at(&short, c.slot + 10).unwrap();
            early(c.slot + 20);
            early(c.ends_at - 1);

            // after the term the long can finish what the short started, at the same payouts: its
            // transaction is another one, because its leaf has another lock
            let done = sign_at(&long, c.ends_at).unwrap();
            assert_ne!(done.txid_hex, first.txid_hex);
            assert_eq!(
                (done.user_payout_sats, done.lp_payout_sats),
                (first.user_payout_sats, first.lp_payout_sats)
            );
            // and the short's own once more
            assert_eq!(
                sign_at(&short, c.ends_at + 10).unwrap().signature_hex,
                first.signature_hex
            );
        }
    }
}

#[tokio::test]
async fn the_other_sides_leaf_is_no_way_to_another_payout() {
    for c in cases() {
        let proofs = proofs(c.slot).await;
        let dir = tempfile::tempdir().unwrap();
        let st = FileStorage::open(dir.path().join("events.json")).unwrap();
        let exit = c.exit(c.short, c.slot);
        evaluate_and_lock_exit_request(&sk(0x21), &exit, c.slot - 300, None, &st).unwrap();
        let sign_at = |r: &DisputeRequest, now: u64| {
            evaluate_and_sign_dispute_locked(&sk(0x21), r, 0.0, 0, now, &st)
        };
        sign_at(&c.request("short_l1", &proofs), c.slot + 10).unwrap();
        let after = c.ends_at + 10;
        let long = c.request("long_l1", &proofs);
        let changed = |f: &dyn Fn(&mut Transaction)| {
            let mut r = long.clone();
            r.raw_tx_hex = edit(&r.raw_tx_hex, f);
            resign_l1(&mut r, c.long);
            r
        };
        let more = changed(&|tx| {
            tx.output[0].value += Amount::from_sat(1_000);
            tx.output[1].value -= Amount::from_sat(1_000);
        });
        // (with the short's own sequence it would be the short's transaction, which the long's leaf
        // does not accept on the chain)
        let sooner = changed(&|tx| tx.input[0].sequence = Sequence::from_consensus((1 << 22) | 5));
        let later = changed(&|tx| tx.lock_time = LockTime::from_consensus(c.ends_at as u32));
        for (name, r) in [("more", more), ("sooner", sooner), ("later", later)] {
            let r = sign_at(&r, after);
            assert!(r.is_err(), "{name} is signed");
            assert!(err(r).contains("already signed"), "{name}");
        }
        sign_at(&changed(&|_| ()), after).unwrap();
        // nor offchain: a coin is settled in one place
        assert!(err(sign_at(&c.request("long_ark", &proofs), after)).contains("already signed"));
    }
}

#[tokio::test]
async fn both_offchain_transactions_carry_the_lock_of_their_leaf() {
    for c in cases() {
        let proofs = proofs(c.slot).await;
        let dir = tempfile::tempdir().unwrap();
        let st = FileStorage::open(dir.path().join("events.json")).unwrap();
        let exit = c.exit(c.short, c.slot);
        evaluate_and_lock_exit_request(&sk(0x21), &exit, c.slot - 300, None, &st).unwrap();
        let refused = |r: DisputeRequest| {
            err(evaluate_and_sign_dispute_locked(
                &sk(0x21),
                &r,
                0.0,
                0,
                c.ends_at + 10,
                &st,
            ))
        };
        type Change = fn(&mut Transaction);
        let changes: [(&str, Change); 3] = [
            ("no lock time", |tx| tx.lock_time = LockTime::ZERO),
            ("an earlier one", |tx| {
                tx.lock_time = LockTime::from_consensus(tx.lock_time.to_consensus_u32() - 1)
            }),
            ("a final input", |tx| tx.input[0].sequence = Sequence::MAX),
        ];
        for (name, f) in changes {
            let mut r = c.request("long_ark", &proofs);
            r.raw_tx_hex = edit(&r.raw_tx_hex, f);
            let e = refused(r);
            assert!(e.contains("lock time"), "{name}: {e}");
            let mut r = c.request("long_ark", &proofs);
            r.raw_ck_tx_hex = edit(&r.raw_ck_tx_hex, f);
            let e = refused(r);
            assert!(e.contains("lock time"), "{name}: {e}");
        }
        // the short's have none, also no relative one
        let relative: fn(&mut Transaction) =
            |tx| tx.input[0].sequence = Sequence::from_consensus((1 << 22) | 100);
        let mut r = c.request("short_ark", &proofs);
        r.raw_tx_hex = edit(&r.raw_tx_hex, relative);
        assert!(refused(r).contains("relative lock"));
        let mut r = c.request("short_ark", &proofs);
        r.raw_ck_tx_hex = edit(&r.raw_ck_tx_hex, relative);
        assert!(refused(r).contains("relative lock"));
        let mut r = c.request("short_ark", &proofs);
        r.raw_tx_hex = edit(&r.raw_tx_hex, |tx| {
            tx.lock_time = LockTime::from_consensus(c.ends_at as u32)
        });
        assert!(refused(r).contains("lock time"));
    }
}

/// Both parties sign the manifest, so this is no attack on one of them; it keeps a contract whose
/// script says something else than its manifest from being settled as if it were locked.
#[test]
fn a_manifest_that_does_not_match_its_leaves_is_refused() {
    for c in cases() {
        let now = c.ends_at + 10;
        let resigned = |name: &str, f: &dyn Fn(&mut DisputeRequest)| {
            let mut r = c.request(name, &[]);
            f(&mut r);
            let hash = compute_manifest_hash(&r);
            r.user_manifest_sig_hex = sign(0x33, hash);
            r.lp_manifest_sig_hex = sign(0x44, hash);
            crate::dispute::evaluate_and_sign_dispute(&sk(0x21), &r, 60_000.0, 0, now)
        };
        // unchanged they pass every check of the lock: only who asked for the slot, which decides who
        // pays the fees, is not known here
        for name in ["long_ark", "long_l1"] {
            let e = err(resigned(name, &|_| ()));
            assert!(e.contains("exact payout mismatch"), "{e}");
        }
        let e = err(resigned("long_l1", &|r| r.long_exit_delay_secs -= 512));
        assert!(e.contains("the long side's leaf waits"), "{e}");
        let e = err(resigned("long_ark", &|r| r.ends_at -= 600));
        assert!(e.contains("not as its manifest says"), "{e}");
        // the sides swapped: the short's leaf has no lock, the long's has
        let swap = |r: &mut DisputeRequest| {
            r.side = if r.side == "long" { "short" } else { "long" }.into()
        };
        assert!(err(resigned("short_ark", &swap)).contains("not as its manifest says"));
        assert!(err(resigned("short_l1", &swap)).contains("the long side's leaf waits"));
        // an older version has no locked leaves
        let e = err(resigned("long_ark", &|r| r.manifest_version = 8));
        assert!(e.contains("not as its manifest says"), "{e}");
        for f in [
            (|r| r.long_exit_delay_secs = 0) as fn(&mut DisputeRequest),
            |r| r.long_exit_delay_secs = 512 * 0x1_0000,
            |r| r.side = "both".into(),
            |r| r.ends_at = 0x1_0000_0000,
        ] {
            assert!(err(resigned("long_ark", &|r| f(r))).contains("v9 manifest"));
        }
    }
}
