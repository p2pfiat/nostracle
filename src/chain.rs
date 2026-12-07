//! What an oracle wants to see onchain before its first signature for a coin.
//!
//! A signature for a coin is given once and stays valid. Given before the coin is onchain, it would
//! be a price the holder may use later or never, and no other transaction could be signed any more.
//! So the coin must be onchain, unspent and past the contract's delay, and the transaction must be
//! one the network accepts now.

use crate::dispute::DisputeRequest;
use anyhow::{bail, ensure, Context, Result};
use kormir::bitcoin::absolute::LockTime;
use kormir::bitcoin::consensus::deserialize;
use kormir::bitcoin::transaction::Version;
use kormir::bitcoin::{OutPoint, ScriptBuf, Transaction};
use serde::Deserialize;
use std::str::FromStr;
use std::time::Duration;

/// Enough for the transaction (about 270 vB) to be relayed by itself.
const MIN_MINER_FEE_SATS: u64 = 300;
const DUST_SATS: u64 = 330;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
/// BIP-68: the delay counts in units of 512 s.
const TYPE_FLAG: u32 = 1 << 22;
const DISABLE_FLAG: u32 = 1 << 31;

/// The coin as the chain shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Coin {
    pub value_sats: u64,
    pub pk_script_hex: String,
    /// Height and time of the block it is in; `None` while unconfirmed.
    pub block: Option<(u32, u64)>,
    pub spent: bool,
    pub tip_height: u32,
    pub tip_mediantime: u64,
}

/// The relative delay of a dispute leaf (`<csv> OP_CSV OP_DROP ...`), as a BIP-68 sequence.
fn leaf_delay(script: &ScriptBuf) -> Result<u32> {
    let n = match script.instructions().next() {
        Some(Ok(ins)) => ins
            .script_num()
            .context("the dispute leaf does not start with a delay")?,
        _ => bail!("the dispute leaf does not start with a delay"),
    };
    let n = u32::try_from(n).context("delay out of range")?;
    ensure!(n & DISABLE_FLAG == 0, "the dispute leaf has no delay");
    Ok(n)
}

/// The transaction the oracle is asked to sign can be broadcast as it is. Without this a party
/// could have one signed that never confirms, and the coin would be stuck.
pub fn check_broadcastable(req: &DisputeRequest) -> Result<u32> {
    let raw = hex::decode(req.raw_tx_hex.trim()).context("invalid raw_tx_hex")?;
    let tx: Transaction = deserialize(&raw).context("invalid dispute transaction")?;
    ensure!(tx.input.len() == 1, "dispute tx must have exactly 1 input");
    ensure!(tx.version == Version::TWO, "dispute tx must be version 2");
    ensure!(
        tx.lock_time == LockTime::ZERO,
        "dispute tx must have no lock time"
    );
    let script =
        hex::decode(req.dispute_script_hex.trim()).context("invalid dispute_script_hex")?;
    let delay = leaf_delay(&ScriptBuf::from_bytes(script))?;
    let sequence = tx.input[0].sequence.to_consensus_u32();
    ensure!(
        sequence == delay,
        "dispute tx has sequence {sequence}, the leaf needs {delay}"
    );
    ensure!(
        req.miner_fee_sats >= MIN_MINER_FEE_SATS,
        "miner_fee_sats {} is below the {MIN_MINER_FEE_SATS} a transaction needs to be relayed",
        req.miner_fee_sats
    );
    for (i, out) in tx.output.iter().enumerate() {
        ensure!(
            out.value.to_sat() >= DUST_SATS,
            "output[{i}] is dust ({})",
            out.value
        );
    }
    if let Some(bounty) = tx.output.get(2) {
        let s = &bounty.script_pubkey;
        ensure!(
            s.is_p2tr() || s.is_p2wpkh() || s.is_p2wsh(),
            "output[2] is not a standard script"
        );
    }
    Ok(delay)
}

/// `coin` is the one of the manifest and can be spent now through a leaf with `delay`.
pub fn check_coin(req: &DisputeRequest, coin: &Coin, delay: u32) -> Result<()> {
    let Some((height, time)) = coin.block else {
        bail!("the coin is not confirmed onchain yet");
    };
    ensure!(!coin.spent, "the coin is already spent onchain");
    ensure!(
        coin.value_sats == req.total_collateral_sats,
        "the coin has {} sats, the manifest says {}",
        coin.value_sats,
        req.total_collateral_sats
    );
    ensure!(
        coin.pk_script_hex
            .eq_ignore_ascii_case(req.vtxo_pk_script_hex.trim()),
        "the coin has another script than the manifest"
    );
    let amount = delay & 0xffff;
    if delay & TYPE_FLAG != 0 {
        let ready = time + u64::from(amount) * 512;
        ensure!(
            coin.tip_mediantime >= ready,
            "the contract's delay has not passed: chain time {}, needs {ready}",
            coin.tip_mediantime
        );
    } else {
        let confs = (coin.tip_height + 1).saturating_sub(height);
        ensure!(
            confs >= amount,
            "the contract's delay has not passed: {confs} of {amount} blocks"
        );
    }
    Ok(())
}

/// Reads the chain from esplora servers, and Arkade coins from Arkade's indexer: the first server in
/// each list that answers.
pub struct Chain {
    http: reqwest::Client,
    urls: Vec<String>,
    ark_urls: Vec<String>,
}

/// An Arkade coin as the indexer shows it (`GET /v1/indexer/vtxos?outpoints=txid:vout`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArkCoin {
    /// A decimal string on the wire.
    pub amount: serde_json::Value,
    pub script: String,
    #[serde(default)]
    pub is_spent: bool,
    #[serde(default)]
    pub is_swept: bool,
    #[serde(default)]
    pub is_unrolled: bool,
    /// Unix epoch (seconds or ms, string or number) when Arkade batch expires.
    #[serde(default)]
    pub expires_at: Option<serde_json::Value>,
}

impl ArkCoin {
    pub fn expires_at_secs(&self) -> Option<u64> {
        let raw = match self.expires_at.as_ref()? {
            serde_json::Value::String(s) => s.trim().parse::<u64>().ok()?,
            v => v.as_u64()?,
        };
        if raw > 10_000_000_000 {
            Some(raw / 1_000)
        } else {
            Some(raw)
        }
    }
}

/// What an Arkade server publishes about itself (`GET /v1/info`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArkInfo {
    /// Compressed key (66 hex chars) that co-signs every offchain step.
    pub signer_pubkey: String,
    /// The leaf of every checkpoint output: `<delay> CSV DROP <forfeit key> CHECKSIG`.
    pub checkpoint_tapscript: String,
}

/// The dispute is about the manifest's Arkade server, and its checkpoint leaf is that server's own.
/// The leaf holds the server's forfeit key, which differs from the key that signs.
pub fn check_ark_info(req: &DisputeRequest, info: &ArkInfo) -> Result<()> {
    check_ark_server(req, info)?;
    ensure!(
        info.checkpoint_tapscript
            .trim()
            .eq_ignore_ascii_case(req.checkpoint_tapscript_hex.trim()),
        "the checkpoint leaf is not the one this Arkade server uses"
    );
    Ok(())
}

/// The coin's Arkade server is the manifest's. A v6 exit request (Phase 1) has no transaction
/// yet, so no checkpoint leaf: the leaf is checked when the exit is signed (Phase 2).
pub fn check_ark_server(req: &DisputeRequest, info: &ArkInfo) -> Result<()> {
    let signer = info.signer_pubkey.trim().to_lowercase();
    let xonly = if signer.len() == 66 {
        &signer[2..]
    } else {
        signer.as_str()
    };
    ensure!(
        xonly == req.ark_server_pubkey_hex.trim().to_lowercase(),
        "this Arkade server is not the manifest's"
    );
    Ok(())
}

#[derive(Deserialize)]
struct ArkVtxos {
    #[serde(default)]
    vtxos: Vec<ArkCoin>,
}

/// `coin` is the Arkade coin of the manifest and can still be spent offchain. The first signature
/// for a coin locks it, so a coin that cannot be spent this way would leave the onchain dispute
/// blocked for nothing.
pub fn check_ark_coin(req: &DisputeRequest, coin: &ArkCoin) -> Result<()> {
    ensure!(!coin.is_spent, "the coin is already spent on Arkade");
    ensure!(
        !coin.is_swept,
        "the coin was swept by Arkade; it can only be recovered"
    );
    ensure!(
        !coin.is_unrolled,
        "the coin is onchain; use an onchain dispute"
    );
    let amount = match &coin.amount {
        serde_json::Value::String(s) => s.parse::<u64>().ok(),
        v => v.as_u64(),
    };
    ensure!(
        amount == Some(req.total_collateral_sats),
        "the coin has {} sats, the manifest says {}",
        coin.amount,
        req.total_collateral_sats
    );
    // the indexer gives the script without the witness version and push, or the full scriptPubKey
    let want = req.vtxo_pk_script_hex.trim().to_lowercase();
    let got = coin.script.trim().to_lowercase();
    ensure!(
        got == want || format!("5120{got}") == want,
        "the coin has another script than the manifest"
    );
    Ok(())
}

#[derive(Deserialize)]
struct EsploraStatus {
    confirmed: bool,
    block_height: Option<u32>,
    block_time: Option<u64>,
}
#[derive(Deserialize)]
struct EsploraOut {
    scriptpubkey: String,
    value: u64,
}
#[derive(Deserialize)]
struct EsploraTx {
    vout: Vec<EsploraOut>,
    status: EsploraStatus,
}
#[derive(Deserialize)]
struct EsploraOutspend {
    spent: bool,
}
#[derive(Deserialize)]
struct EsploraBlock {
    height: u32,
    mediantime: u64,
}

impl Chain {
    pub fn new(http: reqwest::Client, urls: &[String], ark_urls: &[String]) -> Self {
        let clean = |list: &[String]| -> Vec<String> {
            list.iter()
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty())
                .collect()
        };
        Self {
            http,
            urls: clean(urls),
            ark_urls: clean(ark_urls),
        }
    }

    /// `Ok(None)`: the indexer does not know the coin.
    pub async fn ark_coin_at(&self, base: &str, op: &OutPoint) -> Result<Option<ArkCoin>> {
        let res: ArkVtxos = self
            .read(format!(
                "{base}/v1/indexer/vtxos?outpoints={}:{}",
                op.txid, op.vout
            ))
            .await?;
        Ok(res.vtxos.into_iter().next())
    }

    /// Refuses unless the coin of an offchain (v5/v6) dispute is an unspent Arkade coin with the
    /// manifest's amount and script. Without any server configured nothing is looked up.
    pub async fn check_ark(&self, req: &DisputeRequest) -> Result<()> {
        let _ = self.check_ark_expiry(req).await?;
        Ok(())
    }

    /// Same checks as `check_ark`, also returning the coin's `expires_at` unix seconds if reported.
    pub async fn check_ark_expiry(&self, req: &DisputeRequest) -> Result<Option<u64>> {
        if self.ark_urls.is_empty() {
            return Ok(None);
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let mut last = String::new();
        for base in &self.ark_urls {
            match self.read::<ArkInfo>(format!("{base}/v1/info")).await {
                Ok(info) => check_ark_server(req, &info)?,
                Err(e) => {
                    last = format!("{e:#}");
                    continue;
                }
            }
            match self.ark_coin_at(base, &op).await {
                Ok(Some(coin)) => {
                    check_ark_coin(req, &coin)?;
                    return Ok(coin.expires_at_secs());
                }
                Ok(None) => bail!("Arkade does not know the coin"),
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("cannot check the coin on Arkade: {last}")
    }

    /// Phase-1 L1 coin existence check (no `raw_tx_hex` yet): verifies the coin is confirmed,
    /// unspent, and matches the manifest's amount and script.
    pub async fn check_l1_coin_exists(&self, req: &DisputeRequest) -> Result<()> {
        if self.urls.is_empty() {
            return Ok(());
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let mut last = String::new();
        for base in &self.urls {
            match self.coin_at(base, &op).await {
                Ok(Some(coin)) => {
                    ensure!(
                        coin.block.is_some(),
                        "the coin is not confirmed onchain yet"
                    );
                    ensure!(!coin.spent, "the coin is already spent onchain");
                    ensure!(
                        coin.value_sats == req.total_collateral_sats,
                        "the coin has {} sats, the manifest says {}",
                        coin.value_sats,
                        req.total_collateral_sats
                    );
                    ensure!(
                        coin.pk_script_hex
                            .eq_ignore_ascii_case(req.vtxo_pk_script_hex.trim()),
                        "the coin has another script than the manifest"
                    );
                    return Ok(());
                }
                Ok(None) => {
                    bail!("the coin is not onchain yet; it must be exited from Arkade first")
                }
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("cannot check the coin onchain: {last}")
    }

    async fn get(&self, url: String) -> Result<reqwest::Response> {
        Ok(self.http.get(&url).timeout(REQUEST_TIMEOUT).send().await?)
    }

    async fn read<T: serde::de::DeserializeOwned>(&self, url: String) -> Result<T> {
        Ok(self.get(url).await?.error_for_status()?.json().await?)
    }

    /// `Ok(None)`: the server does not know the coin.
    pub async fn coin_at(&self, base: &str, op: &OutPoint) -> Result<Option<Coin>> {
        let res = self.get(format!("{base}/tx/{}", op.txid)).await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let tx: EsploraTx = res.error_for_status()?.json().await?;
        let Some(out) = tx.vout.get(op.vout as usize) else {
            return Ok(None);
        };
        let spend: EsploraOutspend = self
            .read(format!("{base}/tx/{}/outspend/{}", op.txid, op.vout))
            .await?;
        let tip_hash = self
            .get(format!("{base}/blocks/tip/hash"))
            .await?
            .error_for_status()?
            .text()
            .await?;
        let tip: EsploraBlock = self
            .read(format!("{base}/block/{}", tip_hash.trim()))
            .await?;
        let block = match (
            tx.status.confirmed,
            tx.status.block_height,
            tx.status.block_time,
        ) {
            (true, Some(h), Some(t)) => Some((h, t)),
            _ => None,
        };
        Ok(Some(Coin {
            value_sats: out.value,
            pk_script_hex: out.scriptpubkey.clone(),
            block,
            spent: spend.spent,
            tip_height: tip.height,
            tip_mediantime: tip.mediantime,
        }))
    }

    /// Refuses unless the coin of `req` is onchain and the transaction can be broadcast now.
    /// Without any server configured only the transaction is checked.
    pub async fn check(&self, req: &DisputeRequest) -> Result<()> {
        let delay = check_broadcastable(req)?;
        if self.urls.is_empty() {
            return Ok(());
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let mut last = String::new();
        for base in &self.urls {
            match self.coin_at(base, &op).await {
                Ok(Some(coin)) => return check_coin(req, &coin, delay),
                Ok(None) => {
                    bail!("the coin is not onchain yet; it must be exited from Arkade first")
                }
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("cannot check the coin onchain: {last}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kormir::bitcoin::consensus::serialize;
    use kormir::bitcoin::{Amount, Sequence, TxIn, TxOut, Witness};

    /// The CSV of Arkade's Mutinynet exit delay (2,048 s).
    const DELAY: u32 = TYPE_FLAG | 4;

    fn tx() -> Transaction {
        let p2tr = |fill| ScriptBuf::from_bytes([vec![0x51, 0x20], vec![fill; 32]].concat());
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(DELAY),
                witness: Witness::new(),
            }],
            output: (1..=3)
                .map(|i| TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: p2tr(i),
                })
                .collect(),
        }
    }

    fn req(tx: &Transaction) -> DisputeRequest {
        serde_json::from_value(serde_json::json!({
            "contract_id": "pos-1", "vtxo_outpoint": "", "currency": "USD", "total_collateral_sats": 10_000,
            "notional_fiat": 1.0, "opened_at": 0, "dispute_timestamp": 0, "funding_rate_bps_per_day": 0.0,
            "bounty_sats": 1_000, "miner_fee_sats": 350, "fee_paid_sats": 0, "user_pubkey_hex": "",
            "lp_pubkey_hex": "", "user_manifest_sig_hex": "", "lp_manifest_sig_hex": "",
            "raw_tx_hex": hex::encode(serialize(tx)), "vtxo_pk_script_hex": "51200a",
            // <0x400004> CSV DROP
            "dispute_script_hex": "03040040b275", "user_payout_script_hex": "", "lp_payout_script_hex": "",
        }))
        .unwrap()
    }

    fn coin() -> Coin {
        Coin {
            value_sats: 10_000,
            pk_script_hex: "51200A".into(),
            block: Some((100, 1_000_000)),
            spent: false,
            tip_height: 200,
            tip_mediantime: 1_000_000 + 2_048,
        }
    }

    fn refused<T>(r: Result<T>, why: &str) {
        let e = format!("{:#}", r.err().expect("must be refused"));
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn a_normal_transaction_passes() {
        assert_eq!(check_broadcastable(&req(&tx())).unwrap(), DELAY);
    }

    #[test]
    fn refuses_transactions_that_could_never_confirm() {
        let with = |f: fn(&mut Transaction)| {
            let mut t = tx();
            f(&mut t);
            check_broadcastable(&req(&t))
        };
        refused(with(|t| t.version = Version::ONE), "version 2");
        refused(
            with(|t| t.lock_time = LockTime::from_consensus(2_000_000_000)),
            "lock time",
        );
        refused(
            with(|t| t.input[0].sequence = Sequence::from_consensus(DELAY - 1)),
            "sequence",
        );
        refused(
            with(|t| t.input[0].sequence = Sequence::from_consensus(DELAY + 1)),
            "sequence",
        );
        refused(with(|t| t.input[0].sequence = Sequence::MAX), "sequence");
        refused(with(|t| t.output[2].value = Amount::from_sat(1)), "dust");
        refused(
            with(|t| t.output[2].script_pubkey = ScriptBuf::from_bytes(vec![0x61; 40])),
            "standard",
        );
        let mut r = req(&tx());
        r.miner_fee_sats = 0;
        refused(check_broadcastable(&r), "relayed");
        r = req(&tx());
        r.dispute_script_hex = "ac".into();
        refused(check_broadcastable(&r), "delay");
    }

    #[test]
    fn the_coin_must_be_the_manifests_and_spendable_now() {
        let r = req(&tx());
        check_coin(&r, &coin(), DELAY).unwrap();
        let with = |f: fn(&mut Coin)| {
            let mut c = coin();
            f(&mut c);
            check_coin(&r, &c, DELAY)
        };
        refused(with(|c| c.block = None), "not confirmed");
        refused(with(|c| c.spent = true), "already spent");
        refused(with(|c| c.value_sats = 9_999), "9999");
        refused(
            with(|c| c.pk_script_hex = "51200b".into()),
            "another script",
        );
        refused(with(|c| c.tip_mediantime -= 1), "delay has not passed");
    }

    #[test]
    fn a_delay_in_blocks_counts_confirmations() {
        let r = req(&tx());
        let at = |tip| {
            check_coin(
                &r,
                &Coin {
                    tip_height: tip,
                    ..coin()
                },
                10,
            )
        };
        refused(at(108), "9 of 10");
        at(109).unwrap();
    }

    #[tokio::test]
    async fn refuses_when_no_server_answers() {
        let chain = Chain::new(reqwest::Client::new(), &["http://127.0.0.1:9".into()], &[]);
        let mut r = req(&tx());
        r.vtxo_outpoint = format!("{}:0", "ab".repeat(32));
        refused(chain.check(&r).await, "cannot check");
        // no server configured: the operator chose not to check
        Chain::new(reqwest::Client::new(), &[], &[])
            .check(&r)
            .await
            .unwrap();
    }

    /// Against the real server: `cargo test -- --ignored`. The contract coin of the first forced
    /// exit of an LP (2026-11-30), spent since.
    #[tokio::test]
    #[ignore]
    async fn reads_a_real_coin() {
        let chain = Chain::new(reqwest::Client::new(), &[], &[]);
        let base = "https://mutinynet.com/api";
        let op: OutPoint = std::env::var("NOSTRACLE_TEST_OUTPOINT")
            .unwrap()
            .parse()
            .unwrap();
        let coin = chain.coin_at(base, &op).await.unwrap().expect("known");
        assert!(
            coin.block.is_some() && coin.tip_mediantime > coin.block.unwrap().1,
            "{coin:?}"
        );
        println!("{coin:?}");
        let unknown = OutPoint {
            txid: "ab".repeat(32).parse().unwrap(),
            vout: 0,
        };
        assert_eq!(chain.coin_at(base, &unknown).await.unwrap(), None);
    }

    #[test]
    fn the_checkpoint_leaf_must_be_the_servers_own() {
        // Arkade Mutinynet, read on 5 December 2026: the checkpoint holds the forfeit key
        let info = ArkInfo {
            signer_pubkey: "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a"
                .into(),
            checkpoint_tapscript:
                "03080040b27520dfcaec558c7e78cf3e38b898ba8a43cfb5727266bae32c5c5b3aeb32c558aa0bac"
                    .into(),
        };
        let mut r = req(&tx());
        r.ark_server_pubkey_hex = info.signer_pubkey[2..].to_uppercase();
        r.checkpoint_tapscript_hex = info.checkpoint_tapscript.clone();
        check_ark_info(&r, &info).unwrap();
        let mut other = r.clone();
        other.checkpoint_tapscript_hex = other.checkpoint_tapscript_hex.replace("dfcaec", "dfcaed");
        assert!(
            format!("{:#}", check_ark_info(&other, &info).unwrap_err()).contains("checkpoint leaf")
        );
        other = r.clone();
        other.ark_server_pubkey_hex = "ab".repeat(32);
        assert!(format!("{:#}", check_ark_info(&other, &info).unwrap_err())
            .contains("not the manifest's"));
        // a v6 exit request has no transaction yet: only the server is checked, and still refused
        let mut phase1 = r.clone();
        phase1.checkpoint_tapscript_hex = String::new();
        check_ark_server(&phase1, &info).unwrap();
        assert!(check_ark_info(&phase1, &info).is_err());
        phase1.ark_server_pubkey_hex = "ab".repeat(32);
        assert!(
            format!("{:#}", check_ark_server(&phase1, &info).unwrap_err())
                .contains("not the manifest's")
        );
    }

    #[test]
    fn ark_coin_must_be_live_whole_and_the_manifests() {
        let mut r = req(&tx());
        r.vtxo_pk_script_hex = format!("5120{}", "ab".repeat(32));
        let coin = |amount: serde_json::Value, script: &str| ArkCoin {
            amount,
            script: script.into(),
            is_spent: false,
            is_swept: false,
            is_unrolled: false,
            expires_at: None,
        };
        let full = r.vtxo_pk_script_hex.clone();
        check_ark_coin(&r, &coin("10000".into(), &full)).unwrap();
        check_ark_coin(&r, &coin(10_000.into(), &"ab".repeat(32))).unwrap();
        assert!(check_ark_coin(&r, &coin("9999".into(), &full)).is_err());
        assert!(check_ark_coin(
            &r,
            &coin("10000".into(), &format!("5120{}", "cd".repeat(32)))
        )
        .is_err());
        for flag in 0..3 {
            let mut c = coin("10000".into(), &full);
            match flag {
                0 => c.is_spent = true,
                1 => c.is_swept = true,
                _ => c.is_unrolled = true,
            }
            assert!(check_ark_coin(&r, &c).is_err());
        }
    }
}
