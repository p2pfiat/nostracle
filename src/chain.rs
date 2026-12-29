//! What an oracle wants to see onchain before its first signature for a coin.
//!
//! A signature for a coin is given once and stays valid. Given before the coin is onchain, it would
//! be a price the holder may use later or never, and no other transaction could be signed any more.
//! So the coin must be onchain, unspent and past the contract's delay, and the transaction must be
//! one the network accepts now.
//!
//! A v8 contract also pays the watchtower, but only when it did the work: its wallet must have paid
//! the fee of the transaction that put the coin onchain. The chain shows that, see `paid_by`.

use crate::dispute::DisputeRequest;
use anyhow::{bail, ensure, Context, Result};
use kormir::bitcoin::absolute::LockTime;
use kormir::bitcoin::consensus::deserialize;
use kormir::bitcoin::transaction::Version;
use kormir::bitcoin::{OutPoint, ScriptBuf, Transaction};
use serde::Deserialize;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Enough for the transaction (about 270 vB) to be relayed by itself.
const MIN_MINER_FEE_SATS: u64 = 300;
const DUST_SATS: u64 = 330;
/// Pay-to-Anchor: the output through which a child pays the fee of an Arkade transaction.
const P2A_SCRIPT_HEX: &str = "51024e73";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_MAX_ATTEMPTS: usize = 3;
const HTTP_RETRY_BACKOFFS_MS: [u64; 2] = [400, 1_200];
/// Arkade must still sign when an offchain exit is finished. A blind exit is asked for up to one
/// slot (10 minutes) before the oracles sign it, and then the party still has to submit it.
const KEY_MARGIN_REQUEST_SECS: u64 = 2 * 3_600;
const KEY_MARGIN_SIGN_SECS: u64 = 10 * 60;
const ARK_INFO_CACHE_TTL: Duration = Duration::from_secs(600);
const ARK_INFO_STALE_MAX_AGE: Duration = Duration::from_secs(86_400);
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
pub(crate) fn leaf_delay(script: &ScriptBuf) -> Result<u32> {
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
    ark_info_cache: Mutex<HashMap<String, (Instant, ArkInfo)>>,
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
    /// Keys it signed with before. It still does for contracts made with them, until a cutoff.
    #[serde(default)]
    pub deprecated_signers: Vec<DeprecatedSigner>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeprecatedSigner {
    pub pubkey: String,
    /// Unix seconds, a decimal string on the wire; 0 (or absent): no cutoff yet.
    #[serde(default)]
    pub cutoff_date: Option<serde_json::Value>,
}

impl DeprecatedSigner {
    /// `Ok(None)`: no cutoff yet.
    fn cutoff_secs(&self) -> Result<Option<u64>> {
        let secs = match self.cutoff_date.as_ref() {
            None | Some(serde_json::Value::Null) => 0,
            Some(serde_json::Value::String(s)) if s.trim().is_empty() => 0,
            Some(serde_json::Value::String(s)) => s
                .trim()
                .parse()
                .context("Arkade gives an unreadable cutoff date for its former key")?,
            Some(v) => v
                .as_u64()
                .context("Arkade gives an unreadable cutoff date for its former key")?,
        };
        Ok((secs > 0).then_some(secs))
    }
}

/// What the Arkade lookup of a coin is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArkCheck {
    /// Only whether the coin exists.
    Exists,
    /// An exit request (Phase 1): no transaction yet, so no checkpoint leaf.
    Request,
    /// The oracle signs the exit.
    Sign,
}

fn x_only(key: &str) -> String {
    let key = key.trim().to_lowercase();
    if key.len() == 66 {
        key[2..].to_string()
    } else {
        key
    }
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
/// yet, so no checkpoint leaf: the leaf is checked when the exit is signed (Phase 2). A contract
/// made before the server changed its key names a former key of the server.
pub fn check_ark_server(req: &DisputeRequest, info: &ArkInfo) -> Result<()> {
    let key = x_only(&req.ark_server_pubkey_hex);
    ensure!(
        x_only(&info.signer_pubkey) == key
            || info
                .deprecated_signers
                .iter()
                .any(|s| x_only(&s.pubkey) == key),
        "this Arkade server is not the manifest's"
    );
    Ok(())
}

/// Arkade still signs for the manifest's key, `margin` seconds after `now` too. Past the cutoff of a
/// former key it refuses the exit, while an oracle that signed it signs nothing else for the coin:
/// the exit onchain, which needs no signature of the server, would be blocked as well.
pub fn check_ark_key_open(
    req: &DisputeRequest,
    info: &ArkInfo,
    now: u64,
    margin: u64,
) -> Result<()> {
    let key = x_only(&req.ark_server_pubkey_hex);
    if x_only(&info.signer_pubkey) == key {
        return Ok(());
    }
    let former = info
        .deprecated_signers
        .iter()
        .find(|s| x_only(&s.pubkey) == key)
        .context("this Arkade server is not the manifest's")?;
    if let Some(cutoff) = former.cutoff_secs()? {
        ensure!(
            now + margin < cutoff,
            "Arkade has a new key and signs for this contract only until {cutoff}: exit it onchain"
        );
    }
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
    #[serde(default)]
    block_hash: Option<String>,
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
    #[serde(default)]
    txid: Option<String>,
}
#[derive(Deserialize)]
struct EsploraIn {
    txid: String,
    vout: u32,
    prevout: Option<EsploraOut>,
}
/// The transaction that spends an anchor.
#[derive(Deserialize)]
struct EsploraChild {
    vin: Vec<EsploraIn>,
    status: EsploraStatus,
}

/// Whether `child` paid the fee of the transaction `parent` from the wallet with `fee_script_hex`:
/// it spends the anchor and a coin of that wallet, and is in the same block. The parent pays no fee
/// itself, so it is mined only together with the child that pays; an anchor spent in a later block
/// proves nothing.
fn paid_by(
    parent: &OutPoint,
    parent_height: Option<u32>,
    child: &EsploraChild,
    fee_script_hex: &str,
) -> bool {
    let spends_anchor = child
        .vin
        .iter()
        .any(|i| i.vout == parent.vout && i.txid.eq_ignore_ascii_case(&parent.txid.to_string()));
    let from_wallet = child.vin.iter().any(|i| {
        i.prevout
            .as_ref()
            .is_some_and(|p| p.scriptpubkey.eq_ignore_ascii_case(fee_script_hex.trim()))
    });
    spends_anchor
        && from_wallet
        && child.status.confirmed
        && parent_height.is_some()
        && child.status.block_height == parent_height
}

/// The bounty in `req` is the one that is due: the manifest's when the watchtower put the coin
/// onchain, not before the time both parties signed, and none otherwise.
fn check_bounty_due(req: &DisputeRequest, by_watchtower: bool) -> Result<()> {
    if by_watchtower {
        ensure!(
            req.bounty_sats == req.watchtower_bounty_sats,
            "the watchtower put this coin onchain: the dispute must pay its bounty of {} sats",
            req.watchtower_bounty_sats
        );
    } else {
        ensure!(
            req.bounty_sats == 0,
            "the watchtower did not put this coin onchain in its agreed time: the dispute pays no bounty"
        );
    }
    Ok(())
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
            ark_info_cache: Mutex::new(HashMap::new()),
        }
    }

    async fn ark_info_at(&self, base: &str, force_refresh: bool) -> Result<(ArkInfo, bool)> {
        let cached = {
            let guard = self
                .ark_info_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.get(base).cloned()
        };
        if !force_refresh {
            if let Some((at, ref info)) = cached {
                if at.elapsed() < ARK_INFO_CACHE_TTL {
                    return Ok((info.clone(), true));
                }
            }
        }
        match self.read::<ArkInfo>(format!("{base}/v1/info")).await {
            Ok(info) => {
                let mut guard = self
                    .ark_info_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(base.to_string(), (Instant::now(), info.clone()));
                Ok((info, false))
            }
            Err(e) => {
                if !force_refresh {
                    if let Some((at, info)) = cached {
                        if at.elapsed() < ARK_INFO_STALE_MAX_AGE {
                            return Ok((info, true));
                        }
                    }
                }
                Err(e)
            }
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
        let _ = self.check_ark_inner(req, ArkCheck::Sign).await?;
        Ok(())
    }

    /// Same server/coin checks as `check_ark`, without requiring `checkpoint_tapscript_hex`
    /// (Phase-1 exit requests have no transaction yet), returning `expires_at` unix seconds.
    pub async fn check_ark_expiry(&self, req: &DisputeRequest) -> Result<Option<u64>> {
        self.check_ark_inner(req, ArkCheck::Request).await
    }

    async fn check_ark_inner(&self, req: &DisputeRequest, check: ArkCheck) -> Result<Option<u64>> {
        if self.ark_urls.is_empty() {
            return Ok(None);
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let verify = |info: &ArkInfo| match check {
            ArkCheck::Exists => check_ark_server(req, info),
            ArkCheck::Request => check_ark_key_open(req, info, now, KEY_MARGIN_REQUEST_SECS),
            ArkCheck::Sign => {
                check_ark_info(req, info)?;
                check_ark_key_open(req, info, now, KEY_MARGIN_SIGN_SECS)
            }
        };
        let mut last = String::new();
        for base in &self.ark_urls {
            let (info, from_cache) = match self.ark_info_at(base, false).await {
                Ok(pair) => pair,
                Err(e) => {
                    last = format!("{e:#}");
                    continue;
                }
            };
            if let Err(err) = verify(&info) {
                if from_cache {
                    match self.ark_info_at(base, true).await {
                        Ok((fresh, _)) => verify(&fresh)?,
                        Err(_) => return Err(err),
                    }
                } else {
                    return Err(err);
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

    /// Before the checkpoint of an Ark stage-1 lock is released (draft 5, P8): the coin must not
    /// be onchain, nor swept, or its Ark payout and an L1 payout could both complete. The coin
    /// may already show as spent: the server signed the Ark transaction.
    pub async fn check_ark_offchain(&self, req: &DisputeRequest) -> Result<()> {
        if self.ark_urls.is_empty() {
            return Ok(());
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let mut last = String::new();
        for base in &self.ark_urls {
            match self.ark_coin_at(base, &op).await {
                Ok(Some(coin)) => {
                    ensure!(
                        !coin.is_unrolled,
                        "the coin is onchain; use an onchain dispute"
                    );
                    ensure!(!coin.is_swept, "the coin was swept by Arkade");
                    return self.check_not_onchain(&op).await;
                }
                Ok(None) => bail!("Arkade does not know the coin"),
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("cannot check the coin on Arkade: {last}")
    }

    /// The coin's transaction is not on the Bitcoin chain, also not in the mempool: a check that
    /// does not trust the Arkade indexer alone. Skipped when no Esplora server is set.
    async fn check_not_onchain(&self, op: &OutPoint) -> Result<()> {
        if self.urls.is_empty() {
            return Ok(());
        }
        let mut last = String::new();
        for base in &self.urls {
            let res = match self.get(format!("{base}/tx/{}", op.txid)).await {
                Ok(res) => res,
                Err(e) => {
                    last = format!("{e:#}");
                    continue;
                }
            };
            if res.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(());
            }
            if res.status().is_success() {
                bail!("the coin is onchain; use an onchain dispute");
            }
            last = format!("HTTP {}", res.status());
        }
        bail!("cannot check that the coin is not onchain: {last}")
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

    /// Whether the coin of these terms exists, on Arkade or onchain, unspent and as they say.
    pub async fn check_coin(&self, req: &DisputeRequest) -> Result<()> {
        match self.check_ark_inner(req, ArkCheck::Exists).await {
            Ok(_) if !self.ark_urls.is_empty() => Ok(()),
            _ => self.check_l1_coin_exists(req).await,
        }
    }

    async fn get(&self, url: String) -> Result<reqwest::Response> {
        let mut attempt = 0;
        loop {
            match self.http.get(&url).timeout(REQUEST_TIMEOUT).send().await {
                Ok(res) => {
                    let status = res.status();
                    let transient = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || status.is_server_error();
                    if !transient || attempt + 1 >= HTTP_MAX_ATTEMPTS {
                        return Ok(res);
                    }
                }
                Err(err) => {
                    if attempt + 1 >= HTTP_MAX_ATTEMPTS {
                        return Err(err.into());
                    }
                }
            }
            let wait_ms = HTTP_RETRY_BACKOFFS_MS
                .get(attempt)
                .copied()
                .unwrap_or(1_200);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            attempt += 1;
        }
    }

    async fn read<T: serde::de::DeserializeOwned>(&self, url: String) -> Result<T> {
        Ok(self.get(url).await?.error_for_status()?.json().await?)
    }

    /// `Ok(None)`: the server does not know the coin.
    pub async fn coin_at(&self, base: &str, op: &OutPoint) -> Result<Option<Coin>> {
        Ok(self.coin_and_tx_at(base, op).await?.map(|(coin, _)| coin))
    }

    /// The coin, and the transaction that made it.
    async fn coin_and_tx_at(&self, base: &str, op: &OutPoint) -> Result<Option<(Coin, EsploraTx)>> {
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
        let coin = Coin {
            value_sats: out.value,
            pk_script_hex: out.scriptpubkey.clone(),
            block,
            spent: spend.spent,
            tip_height: tip.height,
            tip_mediantime: tip.mediantime,
        };
        Ok(Some((coin, tx)))
    }

    /// Whether the wallet with `fee_script_hex` paid to put the transaction of `op` onchain.
    async fn put_onchain_by(
        &self,
        base: &str,
        op: &OutPoint,
        parent: &EsploraTx,
        fee_script_hex: &str,
        start_at: u64,
    ) -> Result<bool> {
        let Some(vout) = parent
            .vout
            .iter()
            .position(|o| o.scriptpubkey.eq_ignore_ascii_case(P2A_SCRIPT_HEX))
        else {
            return Ok(false);
        };
        let anchor = OutPoint::new(op.txid, vout as u32);
        let spend: EsploraOutspend = self
            .read(format!("{base}/tx/{}/outspend/{vout}", op.txid))
            .await?;
        if !spend.spent {
            return Ok(false);
        }
        let child = spend
            .txid
            .context("the server does not say what spent the anchor")?;
        let child: EsploraChild = self.read(format!("{base}/tx/{child}")).await?;
        if !paid_by(&anchor, parent.status.block_height, &child, fee_script_hex) {
            return Ok(false);
        }
        // the median time of the block, as the watchtower waits for: a miner can date a block up to
        // two hours ahead, but cannot move the median alone
        let hash = parent
            .status
            .block_hash
            .as_deref()
            .context("the server does not say which block the coin is in")?;
        let block: EsploraBlock = self.read(format!("{base}/block/{hash}")).await?;
        Ok(block.mediantime >= start_at)
    }

    /// Refuses unless the coin of `req` is onchain and the transaction can be broadcast now.
    /// Without any server configured only the transaction is checked.
    pub async fn check(&self, req: &DisputeRequest) -> Result<()> {
        let delay = check_broadcastable(req)?;
        if self.urls.is_empty() {
            ensure!(
                req.manifest_version < 8 || req.watchtower_bounty_sats == 0,
                "this oracle has no chain_urls, so it cannot tell whether the watchtower's bounty is due"
            );
            return Ok(());
        }
        let op = OutPoint::from_str(req.vtxo_outpoint.trim()).context("invalid vtxo_outpoint")?;
        let mut last = String::new();
        for base in &self.urls {
            match self.coin_and_tx_at(base, &op).await {
                Ok(Some((coin, coin_tx))) => {
                    check_coin(req, &coin, delay)?;
                    if req.manifest_version < 8 || req.watchtower_bounty_sats == 0 {
                        return Ok(());
                    }
                    match self
                        .put_onchain_by(
                            base,
                            &op,
                            &coin_tx,
                            &req.watchtower_fee_script_hex,
                            req.watchtower_start_at,
                        )
                        .await
                    {
                        Ok(by_watchtower) => return check_bounty_due(req, by_watchtower),
                        Err(e) => last = format!("{e:#}"),
                    }
                }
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
            deprecated_signers: vec![],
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
    fn a_former_key_of_the_server_counts_until_its_cutoff() {
        // Arkade Mutinynet, read on 29 December 2026
        let info: ArkInfo = serde_json::from_value(serde_json::json!({
            "signerPubkey": "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a",
            "checkpointTapscript": "03080040b27520dfcaec558c7e78cf3e38b898ba8a43cfb5727266bae32c5c5b3aeb32c558aa0bac",
            "deprecatedSigners": [
                {"pubkey": "03fa73c6e4876ffb2dfc961d763cca9abc73d4b88efcb8f5e7ff92dc55e9aa553d", "cutoffDate": "1782000000"},
                {"pubkey": "03f823b9b2febc81f4af967e77aed2f541cbd3397c6d8f5a72e32eb7b471af889a", "cutoffDate": "0"}
            ]
        }))
        .unwrap();
        let with = |key: &str| {
            let mut r = req(&tx());
            r.ark_server_pubkey_hex = key.into();
            r.checkpoint_tapscript_hex = info.checkpoint_tapscript.clone();
            r
        };
        let now = 1_798_500_000;
        let active = with(&info.signer_pubkey[2..]);
        let open = with("f823b9b2febc81f4af967e77aed2f541cbd3397c6d8f5a72e32eb7b471af889a");
        let closed = with("fa73c6e4876ffb2dfc961d763cca9abc73d4b88efcb8f5e7ff92dc55e9aa553d");
        for r in [&active, &open] {
            check_ark_info(r, &info).unwrap();
            check_ark_key_open(r, &info, now, KEY_MARGIN_REQUEST_SECS).unwrap();
        }
        // past the cutoff the server is still the manifest's, but it signs no more
        check_ark_info(&closed, &info).unwrap();
        let err = |r: &DisputeRequest, info: &ArkInfo, now, margin| {
            format!(
                "{:#}",
                check_ark_key_open(r, info, now, margin).unwrap_err()
            )
        };
        assert!(err(&closed, &info, now, 0).contains("exit it onchain"));
        // a request needs more time left than the signature that follows it
        let cutoff = 1_782_000_000;
        let near = cutoff - 3_600;
        assert!(err(&closed, &info, near, KEY_MARGIN_REQUEST_SECS).contains("exit it onchain"));
        check_ark_key_open(&closed, &info, near, KEY_MARGIN_SIGN_SECS).unwrap();
        assert!(err(&closed, &info, cutoff - 60, KEY_MARGIN_SIGN_SECS).contains("exit it onchain"));
        // a key the server never had, and a date that cannot be read
        let other = with(&"ab".repeat(32));
        assert!(err(&other, &info, now, 0).contains("not the manifest's"));
        assert!(check_ark_info(&other, &info).is_err());
        let mut odd = info.clone();
        odd.deprecated_signers[1].cutoff_date = Some("soon".into());
        assert!(err(&open, &odd, now, 0).contains("unreadable"));
        odd.deprecated_signers[1].cutoff_date = Some(serde_json::json!(now + 60));
        assert!(err(&open, &odd, now, KEY_MARGIN_SIGN_SECS).contains("exit it onchain"));
        odd.deprecated_signers[1].cutoff_date = None;
        check_ark_key_open(&open, &odd, now, 0).unwrap();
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

    /// Serves fixed JSON by path, until the test ends.
    fn esplora(routes: Vec<(String, String)>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = text.split_whitespace().nth(1).unwrap_or("").to_string();
                let (status, body) = match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => ("200 OK", body.clone()),
                    None => ("404 Not Found", String::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn v8_bounty_is_due_only_to_the_watchtower_that_paid() {
        let coin = "ab".repeat(32);
        let child = "cd".repeat(32);
        let fee = format!("5120{}", "d2".repeat(32));
        let other = format!("5120{}", "d3".repeat(32));
        // the last case: an anchor spent by the watchtower only after the coin was onchain
        // and the coin is in a block of median time 1,000,000, which its miner dated two hours ahead
        for (payer, child_height, spent, start_at, due) in [
            (&fee, 100, true, 1_000_000, true),
            (&fee, 100, true, 1_000_001, false),
            (&other, 100, true, 1_000_000, false),
            (&fee, 101, true, 1_000_000, false),
            (&fee, 100, false, 1_000_000, false),
        ] {
            let base = esplora(vec![
                (
                    format!("/tx/{coin}"),
                    serde_json::json!({
                        "vout": [{"scriptpubkey": "51200a", "value": 10_000},
                                 {"scriptpubkey": "51024e73", "value": 0}],
                        "status": {"confirmed": true, "block_height": 100, "block_time": 1_007_200, "block_hash": "aa"},
                    })
                    .to_string(),
                ),
                (
                    format!("/tx/{coin}/outspend/0"),
                    r#"{"spent":false}"#.into(),
                ),
                (
                    format!("/tx/{coin}/outspend/1"),
                    serde_json::json!({"spent": spent, "txid": child}).to_string(),
                ),
                ("/blocks/tip/hash".into(), "ff".into()),
                (
                    "/block/aa".into(),
                    r#"{"height":100,"mediantime":1000000}"#.into(),
                ),
                (
                    "/block/ff".into(),
                    r#"{"height":200,"mediantime":1100000}"#.into(),
                ),
                (
                    format!("/tx/{child}"),
                    serde_json::json!({
                        "vin": [
                            {"txid": coin, "vout": 1, "prevout": {"scriptpubkey": "51024e73", "value": 0}},
                            {"txid": "ee".repeat(32), "vout": 0, "prevout": {"scriptpubkey": payer, "value": 9_000}},
                        ],
                        "status": {"confirmed": true, "block_height": child_height, "block_time": 1_000_000},
                    })
                    .to_string(),
                ),
            ]);
            let chain = Chain::new(reqwest::Client::new(), &[base], &[]);
            let mut r = req(&tx());
            r.vtxo_outpoint = format!("{coin}:0");
            r.manifest_version = 8;
            r.watchtower_bounty_sats = 1_000;
            r.watchtower_fee_script_hex = fee.clone();
            r.watchtower_start_at = start_at;
            r.bounty_sats = if due { 1_000 } else { 0 };
            chain.check(&r).await.unwrap();
            r.bounty_sats = if due { 0 } else { 1_000 };
            refused(
                chain.check(&r).await,
                if due {
                    "must pay its bounty"
                } else {
                    "pays no bounty"
                },
            );
            // an oracle that cannot look refuses
            refused(
                Chain::new(reqwest::Client::new(), &[], &[]).check(&r).await,
                "has no chain_urls",
            );
            // an older contract is not looked into
            r.manifest_version = 7;
            chain.check(&r).await.unwrap();
        }
    }

    #[tokio::test]
    async fn caches_ark_info_and_retries_transient_errors() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let info_hits = Arc::new(AtomicUsize::new(0));
        let vtxo_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let signer_pk = "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a";
        let ck_leaf =
            "03080040b27520dfcaec558c7e78cf3e38b898ba8a43cfb5727266bae32c5c5b3aeb32c558aa0bac";
        let pk_script = format!("5120{}", "ab".repeat(32));

        let info_hits_t = Arc::clone(&info_hits);
        let vtxo_hits_t = Arc::clone(&vtxo_hits);
        let stop_t = Arc::clone(&stop);
        let ck_leaf_t = ck_leaf.to_string();
        let pk_script_t = pk_script.clone();

        let server_handle = std::thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let mut total = 0;
                        while total < buf.len() {
                            match stream.read(&mut buf[total..]) {
                                Ok(0) => break,
                                Ok(n) => {
                                    total += n;
                                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let req_text = String::from_utf8_lossy(&buf[..total]);
                        let path = req_text
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, body) = if path.starts_with("/v1/info") {
                            let n = info_hits_t.fetch_add(1, Ordering::SeqCst) + 1;
                            if n == 1 {
                                ("503 Service Unavailable", "busy".to_string())
                            } else {
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "signerPubkey": signer_pk,
                                        "checkpointTapscript": ck_leaf_t,
                                    })
                                    .to_string(),
                                )
                            }
                        } else if path.starts_with("/v1/indexer/vtxos") {
                            let n = vtxo_hits_t.fetch_add(1, Ordering::SeqCst) + 1;
                            if n == 1 {
                                ("503 Service Unavailable", "busy".to_string())
                            } else {
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "vtxos": [{
                                            "amount": "10000",
                                            "script": pk_script_t,
                                            "isSpent": false,
                                            "isSwept": false,
                                            "isUnrolled": false,
                                            "expiresAt": 1800000000u64,
                                        }]
                                    })
                                    .to_string(),
                                )
                            }
                        } else {
                            ("404 Not Found", "not found".to_string())
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let chain = Chain::new(reqwest::Client::new(), &[], &[format!("http://{addr}")]);
        let mut phase1 = req(&tx());
        phase1.vtxo_outpoint = format!("{}:0", "ab".repeat(32));
        phase1.vtxo_pk_script_hex = pk_script.clone();
        phase1.ark_server_pubkey_hex = signer_pk[2..].to_string();
        phase1.checkpoint_tapscript_hex = String::new();

        // First call: /v1/info 503->200 (2 hits), /v1/indexer/vtxos 503->200 (2 hits)
        let exp1 = chain.check_ark_expiry(&phase1).await.unwrap();
        assert_eq!(exp1, Some(1_800_000_000));
        // Second Phase-1 call: /v1/info comes from cache (0 new hits), vtxos fetched fresh (+1 hit)
        let exp2 = chain.check_ark_expiry(&phase1).await.unwrap();
        assert_eq!(exp2, Some(1_800_000_000));

        // Phase-2 check_ark requires matching checkpoint_tapscript_hex
        let mut wrong_ck = phase1.clone();
        wrong_ck.checkpoint_tapscript_hex = "00".repeat(20);
        // Cached /v1/info fails check -> force-refreshes once (+1 hit) -> still refuses
        let err = format!("{:#}", chain.check_ark(&wrong_ck).await.unwrap_err());
        assert!(err.contains("checkpoint leaf"), "{err}");

        let mut phase2 = phase1.clone();
        phase2.checkpoint_tapscript_hex = ck_leaf.to_string();
        chain.check_ark(&phase2).await.unwrap();

        stop.store(true, Ordering::Relaxed);
        let _ = server_handle.join();

        // 2 hits on initial 503->200 + 1 hit on force_refresh when wrong_ck failed = 3 total
        assert_eq!(info_hits.load(Ordering::SeqCst), 3);
        // 2 hits on first call (503->200) + 1 on second Phase-1 + 1 on Phase-2 = 4 total
        assert_eq!(vtxo_hits.load(Ordering::SeqCst), 4);
    }
}
