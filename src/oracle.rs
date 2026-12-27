//! The oracle service: announce upcoming price events, attest at maturity,
//! publish both to nostr (draft DLC oracle NIP, kinds 88 / 89), rebroadcast, archive.

use crate::blind;
use crate::chain::Chain;
use crate::config::Config;
use crate::dispute;
use crate::feeds::{self, Feeds};
use crate::nip88;
use crate::price::{self, Fiat};
use crate::relays::{Backfill, Change, TopUp, BACKFILL_PER_TICK};
use crate::social;
use crate::storage::{maturity, FileStorage, Payment, PaymentStatus};
use crate::zaps::{self, BuyerMessage, VerifiedZap, ZapTarget};
use anyhow::{anyhow, Context, Result};
use kormir::storage::Storage;
use kormir::{EventDescriptor, Oracle};
use nostr_sdk::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Max nostr events sent per tick, and the pause between sends: relays
/// (e.g. relay.damus.io) ban clients that burst. A fresh start with the default
/// series (~280 announcements) is published over ~7 minutes.
const PUBLISH_BATCH: usize = 20;
const SEND_SPACING: Duration = Duration::from_millis(1000);
/// Periodically rebroadcast events whose maturity is within this window of now.
/// Far-future announcements are only re-sent while under the relay quorum.
const REBROADCAST_WINDOW: u64 = 2 * 86400;
/// How far back zap receipts are read after a restart.
const ZAP_SCAN_WINDOW: u64 = 7 * 86400;
/// Payment records outlive the scan window, so a replayed receipt is recognised.
const PAYMENT_RETENTION: u64 = 30 * 86400;
/// Cap the in-memory GiftWrap deduplication set so long-lived daemons stay bounded.
const MAX_SEEN_DISPUTE_WRAPS: usize = 10_000;
/// Stored gift wraps a relay may replay when the dispute subscription (re)opens. Without a limit,
/// a relay replays every wrap of the last 48 hours on each reconnect: on relay.snort.social that
/// was over 4,000 wraps (more than 230 MB) per oracle. New wraps still arrive live, and
/// `scan_incoming` polls the latest ones as a safety net.
const STORED_GIFT_WRAPS: usize = 50;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Event id for a pair and maturity, e.g. `btcusd-1763650800`.
pub fn event_id(fiat: Fiat, maturity: u64) -> String {
    format!("{}-{maturity}", fiat.pair())
}

/// Maturities strictly after `now`, aligned to `interval`, up to `now + horizon`.
pub fn upcoming_maturities(now: u64, interval: u64, horizon: u64) -> Vec<u64> {
    let first = (now / interval + 1) * interval;
    (0..)
        .map(|i| first + i * interval)
        .take_while(|m| *m <= now + horizon)
        .collect()
}

/// Union of all series' upcoming maturities, sorted, deduplicated.
pub fn all_maturities(cfg: &Config, now: u64) -> Vec<u64> {
    let set: BTreeSet<u64> = cfg
        .series
        .iter()
        .flat_map(|s| upcoming_maturities(now, s.interval_secs, s.horizon_secs))
        .collect();
    set.into_iter().collect()
}

pub fn load_key(path: &Path) -> Result<kormir::bitcoin::secp256k1::SecretKey> {
    let s = std::fs::read_to_string(path).with_context(|| format!("read key {path:?}"))?;
    let bytes = hex::decode(s.trim()).context("key file is not hex")?;
    kormir::bitcoin::secp256k1::SecretKey::from_slice(&bytes).context("invalid secret key")
}

pub fn heartbeat_path(cfg: &Config) -> PathBuf {
    cfg.db_file.with_extension("heartbeat")
}

fn unit_of(ev: &kormir::storage::OracleEventData) -> Option<String> {
    match &ev.announcement.oracle_event.event_descriptor {
        EventDescriptor::DigitDecompositionEvent(d) => Some(d.unit.clone()),
        _ => None,
    }
}

pub struct Service {
    pub cfg: Config,
    pub oracle: Oracle<FileStorage>,
    oracle_sk: kormir::bitcoin::secp256k1::SecretKey,
    http: reqwest::Client,
    chain: std::sync::Arc<Chain>,
    nostr: Option<Client>,
    /// Key of our Lightning address provider, which signs zap receipts.
    zapper: Option<PublicKey>,
    last_zap_scan: Cell<u64>,
    seen_dispute_wraps: RefCell<HashSet<EventId>>,
    /// Dispute signatures already made public, as `outpoint|leaf`.
    published_sigs: RefCell<HashSet<String>>,
    /// Phase-1 exit requests already made public, as `outpoint|slot`.
    published_exit_reqs: RefCell<HashSet<String>>,
    topup: RefCell<TopUp>,
    backfill: RefCell<Backfill>,
    /// Held by a tick and by zap deliveries, which write the same records. Requests
    /// (`request_exit`, `sign_dispute`) do not take it: they run beside a tick, so a long tick
    /// (catching up after downtime, slow relays) no longer holds them up.
    work: tokio::sync::Mutex<()>,
    /// Part C: what a peer call needs (`peer_api.tor_socks` set), and the calls' shared state.
    peer_ctx: Option<crate::intent::PeerCtx>,
    peer_calls: crate::intent::PeerCalls,
}

/// May this event's attestation be published for everyone at time `t`?
/// Order in which `publish` handles events: lowest first. Nearest to now, matured or not.
fn publish_rank(maturity: u64, t: u64) -> u64 {
    maturity.abs_diff(t)
}

pub fn attestation_is_public(cfg: &Config, maturity: u64, t: u64) -> bool {
    match &cfg.pricing {
        None => true,
        Some(p) => p
            .public_attestation_delay_secs
            .is_some_and(|d| t >= maturity + d),
    }
}

pub fn relay_list_event(keys: &Keys, relays: &[String]) -> Result<Event> {
    let mut list: Vec<(RelayUrl, Option<RelayMetadata>)> = Vec::new();
    for r in relays {
        if let Ok(url) = RelayUrl::parse(r) {
            list.push((url, None));
        }
    }
    Ok(EventBuilder::relay_list(list).sign_with_keys(keys)?)
}

impl Service {
    /// `publish = false` runs everything except talking to relays.
    pub async fn new(cfg: Config, publish: bool) -> Result<Self> {
        let key = load_key(&cfg.key_file)?;
        anyhow::ensure!(
            cfg.db_file.exists(),
            "event db {:?} missing. Starting without it could reuse nonces and leak the \
             oracle key. Restore it from backup (then run `bump-nonces`), or run \
             `nostracle init` for a NEW key.",
            cfg.db_file
        );
        let storage = FileStorage::open(&cfg.db_file)?;
        let oracle = Oracle::from_signing_key(storage, key).map_err(|e| anyhow!("{e}"))?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("nostracle/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let nostr = if publish {
            let client = Client::new(oracle.nostr_keys());
            for r in &cfg.relays {
                client.add_relay(r.as_str()).await?;
            }
            client.connect().await;
            client.wait_for_connection(Duration::from_secs(10)).await;
            Some(client)
        } else {
            None
        };
        let zapper = match (&cfg.pricing, publish) {
            (Some(p), true) => Some(match &p.zapper_pubkey {
                Some(k) => PublicKey::parse(k).context("pricing.zapper_pubkey")?,
                None => {
                    let addr = cfg.profile.lud16.as_deref().unwrap_or_default();
                    zaps::resolve_zapper(&http, addr)
                        .await
                        .with_context(|| format!("look up zap provider of {addr}"))?
                }
            }),
            _ => None,
        };
        let chain = std::sync::Arc::new(Chain::new(http.clone(), &cfg.chain_urls, &cfg.ark_urls));
        let peer_http = cfg
            .peer_api
            .tor_socks
            .as_deref()
            .map(crate::peer_api::tor_client)
            .transpose()
            .context("peer_api.tor_socks")?;
        // a round that peers cannot reach would be decided by this Nostracle alone
        anyhow::ensure!(
            peer_http.is_none() || cfg.peer_api.listen.is_some(),
            "peer_api.tor_socks needs peer_api.listen: the rounds need both"
        );
        // without it, it cannot see that its peers no longer reach it
        anyhow::ensure!(
            peer_http.is_none() || cfg.peer_api.onion_address.is_some(),
            "peer_api.tor_socks needs peer_api.onion_address"
        );
        let topup = TopUp::new(&cfg.relays, &cfg.backup_relays, cfg.min_working_relays);
        let peer_ctx = peer_http.map(|http| crate::intent::PeerCtx {
            http,
            nostr: nostr.clone(),
            secret: key,
            own_hex: hex::encode(dispute::oracle_xonly(&key).serialize()),
            storage: oracle.storage.clone(),
            overrides: cfg
                .peer_api
                .peers
                .iter()
                .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
                .collect(),
            rounds: Default::default(),
            own_url: cfg.peer_api.onion_address.clone(),
            chain: chain.clone(),
        });
        Ok(Self {
            topup: RefCell::new(topup),
            backfill: RefCell::default(),
            work: tokio::sync::Mutex::new(()),
            cfg,
            oracle,
            oracle_sk: key,
            chain,
            http,
            published_sigs: RefCell::default(),
            published_exit_reqs: RefCell::default(),
            nostr,
            zapper,
            last_zap_scan: Cell::new(0),
            seen_dispute_wraps: RefCell::new(HashSet::new()),
            peer_ctx,
            peer_calls: crate::intent::PeerCalls::default(),
        })
    }

    /// Part C: serve the peer API and run the rounds in tasks of their own, if `peer_api.listen`
    /// is set. They share the storage and never touch the main loop.
    pub fn spawn_peer_api(&self) -> Result<()> {
        let Some(listen) = self.cfg.peer_api.listen.clone() else {
            return Ok(());
        };
        let mut state = crate::peer_api::ApiState::new(self.oracle.storage.clone(), self.oracle_sk);
        if let Some(ctx) = &self.peer_ctx {
            state = state.with_peers(ctx.clone(), self.peer_calls.clone());
            let (ctx, calls) = (ctx.clone(), self.peer_calls.clone());
            // before anything is answered or signed
            let again = ctx.rounds.restore(&ctx.me(), now())?;
            calls.send_rounds(&ctx, again);
            tokio::spawn(async move {
                tokio::join!(calls.run_rounds(&ctx), calls.watch_reach(&ctx));
            });
        }
        tokio::spawn(async move {
            if let Err(e) = crate::peer_api::serve(&listen, state).await {
                log::error!("{e:#}");
            }
        });
        Ok(())
    }

    /// Part C: publish this Nostracle's onion address (`kind: 30078`), if one is configured.
    pub async fn publish_peer_address(&self) -> Result<()> {
        let (Some(client), Some(url)) = (&self.nostr, &self.cfg.peer_api.onion_address) else {
            return Ok(());
        };
        let ev = crate::peer_api::address_event(&self.oracle.nostr_keys(), url)?;
        let ok = self.send(client, &ev).await.len();
        log::info!("peer api address {url} accepted by {ok} relays");
        Ok(())
    }

    pub async fn publish_profile(&self) -> Result<()> {
        let Some(client) = &self.nostr else {
            return Ok(());
        };
        let p = &self.cfg.profile;
        let pairs: Vec<_> = self
            .cfg
            .pairs
            .iter()
            .map(|f| format!("BTC/{}", f.code()))
            .collect();
        let series: Vec<_> = self
            .cfg
            .series
            .iter()
            .map(|s| format!("every {}s, {}s ahead", s.interval_secs, s.horizon_secs))
            .collect();
        let pricing = match &self.cfg.pricing {
            None => "Attestations are public.".to_string(),
            Some(x) => format!(
                "Zap an announcement {} sats to receive its attestation by private message. \
                 Zap this profile {} sats with comment `custom <USD|EUR> <unix maturity>` for a \
                 custom event.",
                x.attestation_sats, x.custom_event_sats
            ),
        };
        let about = p.about.clone().unwrap_or_else(|| {
            format!(
                "DLC price oracle (draft DLC oracle NIP, kinds 88/89). Pairs: {}. Series: {}. Event id \
                 <pair>-<unix maturity>, {} binary digits, unit = whole fiat units. Median of \
                 Kraken, Bitstamp, Coinbase, Bitfinex, DIA, Delphi, PriceStr (USD-only feeds are cross-converted for EUR via the median EUR/USD rate). {pricing}",
                pairs.join(", "),
                series.join("; "),
                self.cfg.num_digits
            )
        });
        let mut md = Metadata::new()
            .name(p.name.clone().unwrap_or_else(|| "nostracle".into()))
            .about(about);
        if let Some(l) = &p.lud16 {
            md = md.lud16(l);
        }
        if let Some(w) = &p.website {
            if let Ok(url) = Url::parse(w) {
                md = md.website(url);
            }
        }
        let ev = EventBuilder::metadata(&md).sign_with_keys(&self.oracle.nostr_keys())?;
        client.send_event(&ev).await?;
        let rl = relay_list_event(&self.oracle.nostr_keys(), &self.cfg.relays)?;
        client.send_event(&rl).await?;
        Ok(())
    }

    /// One pass of announce -> attest -> publish -> archive. Safe to call repeatedly.
    pub async fn tick(&self) -> Result<()> {
        let _work = self.work.lock().await;
        let t = now();
        self.announce(t).await?;
        // A failing relay or zap scan must never hold up attesting.
        if let Err(e) = self.process_zaps_locked(t).await {
            log::warn!("zap scan: {e:#}");
        }
        if let Err(e) = self.process_disputes(t).await {
            log::warn!("dispute scan: {e:#}");
        }
        self.tick_after_scans(t).await
    }

    /// Scheduled pass without zap/dispute relay polling (used in daemon mode alongside
    /// persistent Nostr subscriptions).
    pub async fn tick_scheduled(&self) -> Result<()> {
        let _work = self.work.lock().await;
        let t = now();
        self.announce(t).await?;
        self.tick_after_scans(t).await
    }

    /// Safety net for daemon mode: poll relays once for dispute requests and zap receipts that
    /// the persistent subscription may have missed (a relay that silently dropped the
    /// subscription, or a lagged notification stream). Already-handled events are skipped.
    pub async fn scan_incoming(&self) {
        let t = now();
        if let Err(e) = self.process_disputes(t).await {
            log::warn!("fallback dispute scan: {e:#}");
        }
        let Ok(_work) = self.work.try_lock() else {
            log::debug!("fallback zap scan skipped: tick in progress");
            return;
        };
        if let Err(e) = self.process_zaps_locked(t).await {
            log::warn!("fallback zap scan: {e:#}");
        }
    }

    async fn tick_after_scans(&self, t: u64) -> Result<()> {
        self.attest(t).await?;
        self.top_up_relays(t).await;
        self.publish(t).await?;
        self.deliver().await?;
        self.oracle
            .storage
            .archive_payments_before(t.saturating_sub(PAYMENT_RETENTION))?;
        let n = self
            .oracle
            .storage
            .archive_before(t.saturating_sub(self.cfg.archive_after_secs))?;
        if n > 0 {
            log::info!("archived {n} events");
        }
        std::fs::write(heartbeat_path(&self.cfg), t.to_string())?;
        Ok(())
    }

    /// Open persistent Nostr subscriptions for incoming dispute requests (NIP-17 GiftWraps)
    /// and zap receipts so daemon mode does not poll relays every tick.
    pub async fn subscribe_incoming(
        &self,
    ) -> Result<Option<tokio::sync::broadcast::Receiver<RelayPoolNotification>>> {
        let Some(client) = &self.nostr else {
            return Ok(None);
        };
        let t = now();
        let own_pk = self.oracle.nostr_keys().public_key();
        // NIP-59 randomizes outer kind:1059 `created_at` up to 48 hours into the past.
        let dispute_filter = Filter::new()
            .kind(Kind::GiftWrap)
            .pubkey(own_pk)
            .since(Timestamp::from(t.saturating_sub(172_800 + 600)))
            .limit(STORED_GIFT_WRAPS);
        client.subscribe(dispute_filter, None).await?;

        if let Some(zapper) = self.zapper {
            let zap_filter = Filter::new()
                .kind(Kind::ZapReceipt)
                .author(zapper)
                .pubkey(own_pk)
                .since(Timestamp::from(t.saturating_sub(ZAP_SCAN_WINDOW)));
            client.subscribe(zap_filter, None).await?;
        }
        Ok(Some(client.notifications()))
    }

    /// Handle one pushed relay notification from `subscribe_incoming()`.
    pub async fn handle_notification(&self, notification: RelayPoolNotification) -> Result<()> {
        let RelayPoolNotification::Event { event, .. } = notification else {
            return Ok(());
        };
        let t = now();
        match event.kind {
            Kind::GiftWrap => {
                if let Some(client) = &self.nostr {
                    let mut cached_feeds = None;
                    let mut cached_spots = HashMap::new();
                    self.handle_dispute_wrap(
                        client,
                        &event,
                        t,
                        &mut cached_feeds,
                        &mut cached_spots,
                    )
                    .await?;
                }
            }
            Kind::ZapReceipt if self.zapper.is_some_and(|z| event.pubkey == z) => {
                let Ok(_work) = self.work.try_lock() else {
                    log::debug!(
                        "zap receipt deferred: tick in progress; fallback scan will pick it up"
                    );
                    return Ok(());
                };
                if self.handle_zap_receipt(&event, t).await? {
                    self.deliver().await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn announce(&self, t: u64) -> Result<()> {
        for &fiat in &self.cfg.pairs {
            for m in all_maturities(&self.cfg, t) {
                let id = event_id(fiat, m);
                if self
                    .oracle
                    .storage
                    .get_event(id.clone())
                    .await
                    .map_err(|e| anyhow!("{e}"))?
                    .is_some()
                {
                    continue;
                }
                self.oracle
                    .create_numeric_event(
                        id.clone(),
                        self.cfg.num_digits,
                        false,
                        0,
                        fiat.code().to_string(),
                        m as u32,
                    )
                    .await
                    .map_err(|e| anyhow!("announce {id}: {e}"))?;
                log::debug!("announced {id}");
            }
        }
        Ok(())
    }

    async fn attest(&self, t: u64) -> Result<()> {
        let mut prices: HashMap<String, Option<i64>> = HashMap::new();
        let mut nostr_feeds: Option<Feeds> = None;
        // Written in one go below: after an outage there can be dozens.
        let mut missed = Vec::new();
        for ev in self.oracle.storage.list_events() {
            let m = maturity(&ev);
            if !ev.signatures.is_empty() || m > t || self.oracle.storage.is_missed(&ev.event_id) {
                continue;
            }
            if t > m + self.cfg.max_attest_delay_secs {
                log::error!(
                    "MISSED {}: no reliable price within {}s of maturity; contracts will refund",
                    ev.event_id,
                    self.cfg.max_attest_delay_secs
                );
                missed.push(ev.event_id.clone());
                continue;
            }
            let fiat = match unit_of(&ev).as_deref() {
                Some("USD") => Fiat::Usd,
                Some("EUR") => Fiat::Eur,
                other => {
                    log::warn!("{}: unsupported unit {other:?}", ev.event_id);
                    continue;
                }
            };
            if !prices.contains_key(fiat.code()) {
                if nostr_feeds.is_none() {
                    nostr_feeds = Some(feeds::fetch_feeds(&self.cfg.nostr_feeds, t).await);
                }
                let current = nostr_feeds.as_ref().expect("just fetched");
                let quotes = feeds::collect_quotes(&self.http, fiat, current).await;
                let p = match price::aggregate(
                    &quotes,
                    self.cfg.min_sources,
                    self.cfg.min_agreeing,
                    self.cfg.max_deviation,
                ) {
                    Ok(p) => Some(p.round() as i64),
                    Err(e) => {
                        log::warn!("no reliable {} price: {e:#}", fiat.code());
                        None
                    }
                };
                prices.insert(fiat.code().to_string(), p);
            }
            let Some(p) = prices[fiat.code()] else {
                continue;
            };
            self.oracle
                .sign_numeric_event(ev.event_id.clone(), p)
                .await
                .map_err(|e| anyhow!("attest {}: {e}", ev.event_id))?;
            log::info!("attested {} = {p} {}", ev.event_id, fiat.code());
        }
        self.oracle.storage.mark_missed_all(&missed)
    }

    /// Add or drop backup relays; see `relays::TopUp`. Never fails: it must not hold up a tick.
    async fn top_up_relays(&self, t: u64) {
        let Some(client) = &self.nostr else { return };
        let changes = self.topup.borrow_mut().plan(t);
        if changes.is_empty() {
            return;
        }
        for c in &changes {
            let res = match c {
                Change::Add(r) => {
                    log::warn!("too few working relays: adding backup {r}");
                    match client.add_relay(r.as_str()).await {
                        Ok(_) => {
                            client
                                .try_connect_relay(r.as_str(), Duration::from_secs(5))
                                .await
                        }
                        Err(e) => Err(e),
                    }
                }
                Change::Remove(r) => {
                    log::warn!("dropping backup relay {r}: not accepting events");
                    client.remove_relay(r.as_str()).await
                }
            };
            if let Err(e) = res {
                log::warn!("backup relay {c:?}: {e}");
            }
        }
        let current = self.topup.borrow().current();
        match relay_list_event(&self.oracle.nostr_keys(), &current) {
            Ok(rl) => {
                if let Err(e) = client.send_event(&rl).await {
                    log::warn!("relay list: {e}");
                }
            }
            Err(e) => log::warn!("relay list: {e:#}"),
        }
    }

    /// Send `ev` to all relays; returns which accepted it.
    async fn send(&self, client: &Client, ev: &Event) -> HashSet<RelayUrl> {
        let res = client.send_event(ev).await;
        tokio::time::sleep(SEND_SPACING).await;
        match res {
            Ok(out) => {
                for (relay, err) in &out.failed {
                    log::warn!("{relay} rejected {}: {err}", ev.id);
                }
                if ev.kind != Kind::TextNote {
                    self.topup
                        .borrow_mut()
                        .observe(&out.success, out.failed.keys());
                }
                // Any refusal may be a rate limit: catching up with that relay waits.
                let mut backfill = self.backfill.borrow_mut();
                for relay in out.failed.keys() {
                    if ev.kind == Kind::Custom(nip88::KIND_ANNOUNCEMENT) {
                        backfill.failed(relay, ev.id, now());
                    } else {
                        backfill.pause(relay, now());
                    }
                }
                drop(backfill);
                out.success
            }
            Err(e) => {
                log::warn!("send {}: {e}", ev.id);
                HashSet::new()
            }
        }
    }

    /// Send an announcement to the relays that lack it; returns which accepted it. A refusal
    /// does not count against a relay here: catching up is a burst, and the events are old.
    async fn send_backfill(
        &self,
        client: &Client,
        ev: &Event,
        targets: Vec<RelayUrl>,
    ) -> HashSet<RelayUrl> {
        let res = client.send_event_to(targets, ev).await;
        tokio::time::sleep(SEND_SPACING).await;
        let out = match res {
            Ok(out) => out,
            Err(e) => {
                log::warn!("backfill {}: {e}", ev.id);
                return HashSet::new();
            }
        };
        for (relay, err) in &out.failed {
            log::warn!("{relay} rejected backfill {}: {err}", ev.id);
            self.backfill.borrow_mut().failed(relay, ev.id, now());
            // An unreachable relay does count.
            if !client.relay(relay).await.is_ok_and(|r| r.is_connected()) {
                self.topup.borrow_mut().observe([], [relay]);
            }
        }
        self.topup.borrow_mut().observe(&out.success, []);
        self.backfill.borrow_mut().accepted(&out.success);
        out.success
    }

    async fn publish(&self, t: u64) -> Result<()> {
        let Some(client) = &self.nostr else {
            return Ok(());
        };
        let keys = self.oracle.nostr_keys();
        let need = self.cfg.min_relay_acks;
        let relays = self.topup.borrow().current();
        let mut budget = PUBLISH_BATCH;
        let mut backfill_left = BACKFILL_PER_TICK;
        let mut events = self.oracle.storage.list_events();
        // Most urgent first: nearest to now, on either side. After an outage the new prices go
        // out before the rebroadcasts of the last two days; the same events are sent either way.
        events.sort_by_key(|ev| publish_rank(maturity(ev), t));
        let mut unsaved = false;
        for ev in events {
            if budget == 0 {
                break;
            }
            let id = ev.event_id.clone();
            let rec = self.oracle.storage.nostr_record(&id);
            let unit = unit_of(&ev).unwrap_or_default();

            let ann_ev = match rec.announcement.clone() {
                Some(e) => e,
                None => {
                    let fee = self.cfg.pricing.as_ref().map(|p| p.attestation_sats);
                    let e = nip88::announcement_event(&keys, &ev.announcement, &relays, fee)?;
                    self.oracle
                        .storage
                        .update_nostr(&id, |r| r.announcement = Some(e.clone()))?;
                    e
                }
            };
            let att_ev = match (&rec.attestation, ev.attestation()) {
                (Some(e), _) => Some(e.clone()),
                (None, Some(att)) => {
                    let e = nip88::attestation_event(&keys, &att, &unit, ann_ev.id)?;
                    self.oracle
                        .storage
                        .update_nostr(&id, |r| r.attestation = Some(e.clone()))?;
                    Some(e)
                }
                (None, None) => None,
            };

            let m = maturity(&ev);
            let rebroadcast = m + REBROADCAST_WINDOW >= t
                && m <= t + REBROADCAST_WINDOW
                && rec.last_broadcast + self.cfg.rebroadcast_secs <= t;
            let send_ann = rec.announcement_acks < need || rebroadcast;
            // Relays added since, or that refused it. Nobody needs the nonces of matured events.
            // Only a few per pass: catching up is never urgent, and a burst gets us banned.
            let lacking = if m > t && !send_ann && backfill_left > 0 {
                let working: Vec<String> = relays
                    .iter()
                    .filter(|r| self.topup.borrow().works(r))
                    .cloned()
                    .collect();
                self.backfill
                    .borrow()
                    .targets(&working, &rec.announcement_accepted, ann_ev.id, t)
            } else {
                Vec::new()
            };
            let public = attestation_is_public(&self.cfg, m, t);
            let send_att =
                public && att_ev.is_some() && (rec.attestation_acks < need || rebroadcast);
            let last_social = self.oracle.storage.last_social_post(&unit);
            let can_social = self.cfg.social_feed.enabled
                && public
                && ev.attestation().is_some()
                && rec.social_note_acks < need
                && (rec.social_note.is_some()
                    || t >= last_social.saturating_add(self.cfg.social_feed.min_interval_secs));
            if !send_ann && lacking.is_empty() && !send_att && !can_social {
                continue;
            }

            // A catch-up must not put off the next rebroadcast to all relays.
            let full_send = send_ann || send_att || can_social;
            let mut ann_acks = rec.announcement_acks;
            let mut att_acks = rec.attestation_acks;
            let mut social_acks = rec.social_note_acks;
            let mut accepted = HashSet::new();
            if send_ann {
                budget -= 1;
                accepted = self.send(client, &ann_ev).await;
                ann_acks = ann_acks.max(accepted.len());
            } else if !lacking.is_empty() {
                budget -= 1;
                backfill_left -= 1;
                accepted = self.send_backfill(client, &ann_ev, lacking).await;
            }
            if let (true, Some(a)) = (send_att, &att_ev) {
                budget = budget.saturating_sub(1);
                att_acks = att_acks.max(self.send(client, a).await.len());
                if att_acks >= need && rec.attestation_acks < need {
                    log::info!("published attestation {id} ({att_acks} relays)");
                }
            }
            if can_social {
                let social_ev = match rec.social_note.clone() {
                    Some(e) => Some(e),
                    None => match (Fiat::from_code(&unit), ev.attestation()) {
                        (Some(fiat), Some(att)) => match social::decode_attested_price(&att) {
                            Ok(price_fiat) => {
                                let note = social::price_note(
                                    &keys,
                                    fiat,
                                    price_fiat,
                                    Some(&id),
                                    &self.cfg.social_feed,
                                    att_ev.as_ref().map(|a| a.id),
                                )?;
                                self.oracle
                                    .storage
                                    .update_nostr(&id, |r| r.social_note = Some(note.clone()))?;
                                Some(note)
                            }
                            Err(e) => {
                                log::warn!("social note decode {id}: {e:#}");
                                None
                            }
                        },
                        _ => None,
                    },
                };
                if let Some(note) = &social_ev {
                    budget = budget.saturating_sub(1);
                    social_acks = social_acks.max(self.send(client, note).await.len());
                    if social_acks >= need && rec.social_note_acks < need {
                        self.oracle.storage.set_last_social_post(&unit, t)?;
                        log::info!("published social price note for {id} ({social_acks} relays)");
                    }
                }
            }
            if ann_acks < need {
                log::warn!("announcement {id}: only {ann_acks}/{need} relays accepted");
            }
            unsaved = true;
            self.oracle.storage.update_nostr_unsaved(&id, |r| {
                r.announcement_acks = ann_acks;
                r.attestation_acks = att_acks;
                r.social_note_acks = social_acks;
                // Relays dropped since stay listed, so a backup that returns is not refilled.
                for x in accepted.iter().map(|u| u.to_string()) {
                    if !r.announcement_accepted.contains(&x) {
                        r.announcement_accepted.push(x);
                    }
                }
                if full_send {
                    r.last_broadcast = t;
                }
            });
        }
        // One write for the whole pass, not one per event.
        if unsaved {
            self.oracle.storage.save()?;
        }
        Ok(())
    }

    async fn handle_zap_receipt(&self, receipt: &Event, t: u64) -> Result<bool> {
        let Some(zapper) = self.zapper else {
            return Ok(false);
        };
        let oracle_pk = self.oracle.nostr_keys().public_key();
        match zaps::verify_receipt(receipt, &zapper, &oracle_pk) {
            Ok(zap) if self.oracle.storage.has_payment(&zap.payment_hash) => Ok(false),
            Ok(zap) => {
                self.handle_zap(zap, t).await?;
                Ok(true)
            }
            Err(e) => {
                log::warn!("ignoring zap receipt {}: {e:#}", receipt.id);
                Ok(false)
            }
        }
    }

    /// Read new zap receipts and record what they pay for. Caller holds `work`.
    async fn process_zaps_locked(&self, t: u64) -> Result<()> {
        let (Some(client), Some(zapper)) = (&self.nostr, self.zapper) else {
            return Ok(());
        };
        let oracle_pk = self.oracle.nostr_keys().public_key();
        let last = self.last_zap_scan.get();
        // Overlap scans: receipts can reach a relay late. Payment hashes dedup.
        let since = if last == 0 {
            t.saturating_sub(ZAP_SCAN_WINDOW)
        } else {
            last.saturating_sub(3600)
        };
        let filter = Filter::new()
            .kind(Kind::ZapReceipt)
            .author(zapper)
            .pubkey(oracle_pk)
            .since(Timestamp::from(since));
        let receipts = client.fetch_events(filter, Duration::from_secs(10)).await?;
        for r in receipts.iter() {
            self.handle_zap_receipt(r, t).await?;
        }
        self.last_zap_scan.set(t);
        Ok(())
    }

    async fn handle_zap(&self, zap: VerifiedZap, t: u64) -> Result<()> {
        let Some(pricing) = self.cfg.pricing.clone() else {
            return Ok(());
        };
        let st = &self.oracle.storage;
        let outcome: Result<String, String> = match zap.target {
            ZapTarget::Tip => {
                log::info!("tip of {} sats", zap.sats);
                st.insert_payment(payment(&zap, None, t, PaymentStatus::Tip))?;
                return Ok(());
            }
            ZapTarget::Announcement(id) => {
                let found = st.list_events().into_iter().find(|e| {
                    st.nostr_record(&e.event_id)
                        .announcement
                        .is_some_and(|a| a.id == id)
                });
                match found {
                    None => Err("zapped event is not a live announcement".to_string()),
                    Some(_) if zap.sats < pricing.attestation_sats => Err(format!(
                        "paid {} sats, an attestation costs {}",
                        zap.sats, pricing.attestation_sats
                    )),
                    Some(e) if st.is_missed(&e.event_id) => {
                        Err("this event was missed and will never be attested".to_string())
                    }
                    Some(e) => Ok(e.event_id),
                }
            }
            ZapTarget::Custom { fiat, maturity } => {
                let m = maturity as u64;
                if zap.sats < pricing.custom_event_sats {
                    Err(format!(
                        "paid {} sats, a custom event costs {}",
                        zap.sats, pricing.custom_event_sats
                    ))
                } else if !self.cfg.pairs.contains(&fiat) {
                    Err(format!("pair {} is not offered", fiat.code()))
                } else if m < t + pricing.custom_min_lead_secs
                    || m > t + pricing.custom_max_horizon_secs
                {
                    Err(format!(
                        "maturity must be {}s to {}s from now",
                        pricing.custom_min_lead_secs, pricing.custom_max_horizon_secs
                    ))
                } else {
                    let id = event_id(fiat, m);
                    self.ensure_custom_event(&id, fiat, maturity).await?;
                    Ok(id)
                }
            }
        };
        let buyer_msg = match outcome {
            Ok(id) => {
                st.insert_payment(payment(&zap, Some(id.clone()), t, PaymentStatus::Pending))?;
                let ev = st.list_events().into_iter().find(|e| e.event_id == id);
                let ann = st.nostr_record(&id).announcement;
                log::info!("paid: {id}, {} sats", zap.sats);
                match (ev, ann) {
                    (Some(ev), Some(ann)) => BuyerMessage::Paid {
                        event_id: id,
                        announcement_id: ann.id.to_hex(),
                        maturity: maturity(&ev) as u32,
                    },
                    _ => return Ok(()),
                }
            }
            Err(message) => {
                log::warn!(
                    "rejected zap {} ({} sats): {message}",
                    zap.payment_hash,
                    zap.sats
                );
                st.insert_payment(payment(
                    &zap,
                    None,
                    t,
                    PaymentStatus::Rejected(message.clone()),
                ))?;
                BuyerMessage::Error {
                    payment_hash: zap.payment_hash.clone(),
                    message,
                }
            }
        };
        // Best effort: the attestation itself is retried until delivered.
        if let Err(e) = self.send_dm(zap.buyer, &buyer_msg).await {
            log::warn!("message to buyer: {e:#}");
        }
        Ok(())
    }

    /// Create (if needed) a custom event and publish its announcement now.
    async fn ensure_custom_event(&self, id: &str, fiat: Fiat, maturity: u32) -> Result<()> {
        let st = &self.oracle.storage;
        let existing = st
            .get_event(id.to_string())
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let data = match existing {
            Some(d) => d,
            None => {
                self.oracle
                    .create_numeric_event(
                        id.to_string(),
                        self.cfg.num_digits,
                        false,
                        0,
                        fiat.code().to_string(),
                        maturity,
                    )
                    .await
                    .map_err(|e| anyhow!("custom event {id}: {e}"))?;
                st.get_event(id.to_string())
                    .await
                    .map_err(|e| anyhow!("{e}"))?
                    .ok_or_else(|| anyhow!("custom event {id} not stored"))?
            }
        };
        if st.nostr_record(id).announcement.is_none() {
            let fee = self.cfg.pricing.as_ref().map(|p| p.attestation_sats);
            let e = nip88::announcement_event(
                &self.oracle.nostr_keys(),
                &data.announcement,
                &self.cfg.relays,
                fee,
            )?;
            st.update_nostr(id, |r| r.announcement = Some(e.clone()))?;
            if let Some(client) = &self.nostr {
                let acks = self.send(client, &e).await.len();
                st.update_nostr(id, |r| r.announcement_acks = acks)?;
            }
        }
        Ok(())
    }

    /// Deliver attestations to everyone who paid for them.
    async fn deliver(&self) -> Result<()> {
        if self.nostr.is_none() {
            return Ok(());
        }
        let st = &self.oracle.storage;
        let keys = self.oracle.nostr_keys();
        for p in st
            .payments()
            .into_iter()
            .filter(|p| p.status == PaymentStatus::Pending)
        {
            let id = p.event_id.clone().unwrap_or_default();
            let ev = st.get_event(id.clone()).await.map_err(|e| anyhow!("{e}"))?;
            let buyer = PublicKey::parse(&p.buyer)?;
            let Some(ev) = ev else {
                st.set_payment_status(
                    &p.payment_hash,
                    PaymentStatus::Failed("event not found".into()),
                )?;
                continue;
            };
            if st.is_missed(&id) {
                let message = "this event was missed and will never be attested".to_string();
                log::error!(
                    "REFUND DUE: {} sats, payment {}: {message}",
                    p.sats,
                    p.payment_hash
                );
                let msg = BuyerMessage::Error {
                    payment_hash: p.payment_hash.clone(),
                    message: message.clone(),
                };
                if self.send_dm(buyer, &msg).await.is_ok() {
                    st.set_payment_status(&p.payment_hash, PaymentStatus::Failed(message))?;
                }
                continue;
            }
            let Some(att) = ev.attestation() else {
                continue;
            };
            let rec = st.nostr_record(&id);
            let Some(ann) = rec.announcement else {
                continue;
            };
            let att_ev = match rec.attestation {
                Some(e) => e,
                None => {
                    let unit = unit_of(&ev).unwrap_or_default();
                    let e = nip88::attestation_event(&keys, &att, &unit, ann.id)?;
                    st.update_nostr(&id, |r| r.attestation = Some(e.clone()))?;
                    e
                }
            };
            let msg = BuyerMessage::Attestation {
                event_id: id.clone(),
                announcement_id: ann.id.to_hex(),
                attestation: att_ev.as_json(),
            };
            match self.send_dm(buyer, &msg).await {
                Ok(()) => {
                    st.set_payment_status(&p.payment_hash, PaymentStatus::Delivered)?;
                    log::info!("delivered attestation {id}");
                }
                Err(e) => log::warn!("deliver {id}: {e:#}"),
            }
        }
        Ok(())
    }

    async fn handle_dispute_wrap(
        &self,
        client: &Client,
        ev: &Event,
        t: u64,
        cached_feeds: &mut Option<Feeds>,
        cached_spots: &mut HashMap<String, Result<f64, String>>,
    ) -> Result<()> {
        {
            let mut seen = self.seen_dispute_wraps.borrow_mut();
            if seen.len() >= MAX_SEEN_DISPUTE_WRAPS {
                seen.clear();
            }
            if !seen.insert(ev.id) {
                return Ok(());
            }
        }
        let Ok(unwrapped) = client.unwrap_gift_wrap(ev).await else {
            return Ok(());
        };
        if let Some(exit_rpc) = blind::parse_exit_request_rpc(&unwrapped.rumor.content) {
            return self
                .handle_exit_request_wrap(client, unwrapped.sender, exit_rpc)
                .await;
        }
        let Some(mut rpc) = dispute::parse_dispute_rpc(&unwrapped.rumor.content) else {
            return Ok(());
        };
        let min_fee_sats = self
            .cfg
            .pricing
            .as_ref()
            .map(|p| p.attestation_sats)
            .unwrap_or(0);
        let cur_code = rpc.params.currency.to_uppercase();
        let fiat_opt = self
            .cfg
            .pairs
            .iter()
            .copied()
            .find(|p| p.code().eq_ignore_ascii_case(&cur_code));
        let refuse = |error: String| dispute::DisputeRpcResponse {
            msg_type: "p2pfiat-rpc-res".into(),
            req_id: rpc.req_id.clone(),
            ok: false,
            result: None,
            error: Some(error),
        };
        let mut reply = match fiat_opt {
            None => refuse(format!("unsupported currency {cur_code}")),
            Some(fiat) => {
                if rpc.params.manifest_version >= 6 {
                    // v6 Blind Oracles settle strictly at the locked slot's attested median;
                    // supplement any omitted attestations from the peers and the Nostr relays.
                    rpc.params.slot_attestations =
                        self.supplement_slot_attestations(client, &rpc.params).await;
                    self.supplement_lock_records(client, &mut rpc.params).await;
                    let gate = self
                        .knows_the_prices(&mut rpc.params)
                        .and_then(|()| self.sign_intent_gate(&rpc.params));
                    let checked = match gate {
                        Ok(()) => self.check_onchain(&rpc.params).await,
                        Err(e) => Err(e),
                    };
                    // a round may have started during the lookup; no `await` from here to signing
                    let checked = checked.and_then(|()| self.no_round_runs(&rpc.params));
                    match checked {
                        Ok(()) => {
                            log::info!(
                                "signing v6 blind dispute {} ({cur_code} @ slot {})",
                                rpc.params.contract_id,
                                rpc.params.target_slot_epoch
                            );
                            dispute::dispute_rpc_reply_locked(
                                &self.oracle_sk,
                                &rpc,
                                0.0,
                                min_fee_sats,
                                now(),
                                &self.oracle.storage,
                            )
                        }
                        Err(e) => {
                            log::info!("not signing v6 {}: {e:#}", rpc.params.contract_id);
                            refuse(format!("{e:#}"))
                        }
                    }
                } else {
                    if !cached_spots.contains_key(&cur_code) {
                        if cached_feeds.is_none() {
                            *cached_feeds =
                                Some(feeds::fetch_feeds(&self.cfg.nostr_feeds, t).await);
                        }
                        let quotes = feeds::collect_quotes(
                            &self.http,
                            fiat,
                            cached_feeds.as_ref().expect("just fetched"),
                        )
                        .await;
                        let agg = price::aggregate(
                            &quotes,
                            self.cfg.min_sources,
                            self.cfg.min_agreeing,
                            self.cfg.max_deviation,
                        )
                        .map_err(|e| format!("{e:#}"));
                        cached_spots.insert(cur_code.clone(), agg);
                    }
                    match cached_spots.get(&cur_code) {
                        Some(Ok(live_spot)) => match self.check_onchain(&rpc.params).await {
                            Ok(()) => {
                                log::info!(
                                    "signing on-demand dispute {} ({cur_code} @ {live_spot:.2})",
                                    rpc.params.contract_id
                                );
                                dispute::dispute_rpc_reply_locked(
                                    &self.oracle_sk,
                                    &rpc,
                                    *live_spot,
                                    min_fee_sats,
                                    now(),
                                    &self.oracle.storage,
                                )
                            }
                            Err(e) => {
                                log::info!("not signing {}: {e:#}", rpc.params.contract_id);
                                refuse(format!("{e:#}"))
                            }
                        },
                        Some(Err(err)) => refuse(format!("price unavailable: {err}")),
                        None => return Ok(()),
                    }
                }
            }
        };
        let is_ark_ck_release = reply.result.as_ref().is_some_and(|res| {
            crate::offchain::is_ark(&rpc.params) && !res.ck_signature_hex.is_empty()
        });
        if is_ark_ck_release {
            if let Some(res) = &reply.result {
                // Stored before it is published, so a crash in between can only block the L1
                // payout, never allow it next to a completed Ark payout (draft 5, P8).
                let outpoint = &rpc.params.vtxo_outpoint;
                let stored = dispute::note_checkpoint_released(&self.oracle.storage, outpoint, res);
                let still_stage_one = self
                    .oracle
                    .storage
                    .get_dispute_lock(outpoint)
                    .is_some_and(|l| dispute::is_ark_stage_one(&l));
                if let Err(e) = &stored {
                    reply = refuse(format!("cannot store the checkpoint release: {e:#}"));
                } else if still_stage_one {
                    // never hand out a checkpoint signature the lock does not know of
                    reply = refuse("the checkpoint release was not stored".into());
                } else if !self.publish_signature(client, &rpc.params, res).await {
                    if matches!(stored, Ok(true)) {
                        if let Err(e) =
                            dispute::note_checkpoint_withheld(&self.oracle.storage, outpoint, res)
                        {
                            log::warn!("cannot undo the checkpoint release: {e:#}");
                        }
                    }
                    reply = refuse(
                        "failed to publish final_ark_tx_b64 to any Nostr relay; withholding ck_signature_hex"
                            .into(),
                    );
                }
            }
        }
        let reply_json = serde_json::to_string(&reply).unwrap_or_default();
        if let Err(e) = client
            .send_private_msg(unwrapped.sender, reply_json, [])
            .await
        {
            log::warn!("dispute reply to {}: {e:#}", unwrapped.sender);
        }
        if !is_ark_ck_release {
            if let Some(res) = &reply.result {
                self.publish_signature(client, &rpc.params, res).await;
            }
        }
        Ok(())
    }

    /// Listen for incoming NIP-17 `sign_dispute` RPC requests (BIP-342 Leaf 2 On-Demand Disputes)
    /// and reply with a verified BIP-340 Schnorr signature at the live aggregated spot price.
    async fn process_disputes(&self, t: u64) -> Result<()> {
        let Some(client) = &self.nostr else {
            return Ok(());
        };
        let own_pk = self.oracle.nostr_keys().public_key();
        // NIP-59 randomizes outer kind:1059 `created_at` up to 48 hours into the past
        // (used by nostr-sdk clients such as ark-watchtower).
        let filter = Filter::new()
            .kind(Kind::GiftWrap)
            .pubkey(own_pk)
            .since(Timestamp::from(t.saturating_sub(172_800 + 600)))
            .limit(STORED_GIFT_WRAPS);
        let events = client
            .fetch_events(filter, Duration::from_secs(4))
            .await
            .context("fetch kind-1059 dispute requests")?;

        let mut cached_feeds: Option<Feeds> = None;
        let mut cached_spots: HashMap<String, Result<f64, String>> = HashMap::new();
        for ev in events.into_iter() {
            self.handle_dispute_wrap(client, &ev, t, &mut cached_feeds, &mut cached_spots)
                .await?;
        }
        Ok(())
    }

    /// Part C: nothing is signed for the first time while a round runs on the locked slot: what
    /// this Nostracle said in it would no longer be true.
    fn no_round_runs(&self, req: &dispute::DisputeRequest) -> Result<()> {
        let storage = &self.oracle.storage;
        let (Some(ctx), None, Some(lock)) = (
            &self.peer_ctx,
            storage.get_dispute_lock(&req.vtxo_outpoint),
            storage.get_exit_lock(&req.vtxo_outpoint),
        ) else {
            return Ok(());
        };
        anyhow::ensure!(
            ctx.rounds
                .running(&req.vtxo_outpoint, lock.target_slot_epoch)
                .is_none(),
            "the Nostracles are deciding on slot {}; retry in a few minutes",
            lock.target_slot_epoch
        );
        self.knows_the_rounds(ctx, req)
    }

    /// Part C, 3.6: refuse, and start catching up, when this Nostracle was away and may not know
    /// what its peers decided on the coin.
    fn knows_the_rounds(
        &self,
        ctx: &crate::intent::PeerCtx,
        manifest: &dispute::DisputeRequest,
    ) -> Result<()> {
        let t = now();
        if ctx.rounds.is_current(&ctx.me(), manifest, t) {
            return Ok(());
        }
        // Anyone can send an exit request. `PeerCalls::catch_up` looks an unknown coin up first.
        dispute::verify_manifest_signatures(manifest)?;
        let outpoint = &manifest.vtxo_outpoint;
        anyhow::ensure!(
            crate::intent::known_manifest_hash(&self.oracle.storage, outpoint).is_none()
                || crate::intent::knows_contract(&self.oracle.storage, manifest),
            "another contract than the one this Nostracle knows for {outpoint}"
        );
        anyhow::ensure!(
            manifest
                .oracle_pubkeys_hex
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(&ctx.own_hex)),
            "this Nostracle is not in the coin's quorum"
        );
        self.peer_calls.catch_up(ctx, manifest, t);
        Err(anyhow!(
            "this Nostracle was away and first reads what the others decided; retry in a few minutes"
        ))
    }

    /// Start a round on `slot` (`reason`: `None` for the one whose time has come) and say what the
    /// requester should do.
    fn settle_by_round(
        &self,
        ctx: &crate::intent::PeerCtx,
        manifest: &dispute::DisputeRequest,
        slot: u64,
        reason: Option<crate::round::Reason>,
        extra: &crate::storage::SlotEvidence,
    ) -> anyhow::Error {
        let (storage, t) = (&self.oracle.storage, now());
        if let Err(e) = self.knows_the_rounds(ctx, manifest) {
            return e;
        }
        if ctx.rounds.running(&manifest.vtxo_outpoint, slot).is_none() {
            let Some(reason) =
                reason.or_else(|| crate::rounds::reason_for(storage, manifest, slot, t))
            else {
                return anyhow!("the Nostracles cannot decide on slot {slot} yet; retry later");
            };
            match ctx
                .rounds
                .begin(&ctx.me(), manifest, slot, reason, extra, t)
            {
                Ok(out) => self.peer_calls.send_rounds(ctx, out),
                Err(e) => return anyhow!("no round on slot {slot}: {e:#}"),
            }
        }
        anyhow!("the Nostracles are deciding on slot {slot}; retry in a few minutes")
    }

    /// Part C, B1: before the first signature for a coin, tell the peers (`sign-intent`) and sign
    /// only on their answers. The peers are asked in a task of its own; until they answered (or
    /// Δ passed) the request is refused with "retry". Off without `peer_api.tor_socks`.
    fn sign_intent_gate(&self, req: &dispute::DisputeRequest) -> Result<()> {
        let Some(ctx) = &self.peer_ctx else {
            return Ok(());
        };
        let storage = &self.oracle.storage;
        if storage.get_dispute_lock(&req.vtxo_outpoint).is_some() {
            return Ok(()); // the same payout again: already committed
        }
        let Some(lock) = storage.get_exit_lock(&req.vtxo_outpoint) else {
            return Ok(()); // refused later: no Phase-1 lock
        };
        if lock.manifest_hash_hex != hex::encode(dispute::compute_manifest_hash_v6_fields(req)) {
            return Ok(()); // refused later: another contract than the lock's
        }
        self.no_round_runs(req)?;
        if let Some((c, r)) = storage.commitment(&req.vtxo_outpoint) {
            anyhow::ensure!(
                c == lock.target_slot_epoch,
                "slot {c} of this coin is committed for {r}; not signing slot {}",
                lock.target_slot_epoch
            );
        }
        let mut manifest = req.clone();
        // The price signing would use: a frozen set wins over the request's attestations
        // (`blind::slot_price`), so the peers are shown that one.
        let frozen_key = blind::frozen_slot_key(
            &req.currency,
            lock.target_slot_epoch,
            &req.oracle_pubkeys_hex,
            req.oracle_quorum_threshold,
        );
        if let Some(frozen) = storage.get_frozen_slot(&frozen_key) {
            manifest.slot_attestations = frozen;
        }
        if let Some(own) = self.own_lock_record(&req.vtxo_outpoint) {
            if !manifest.lock_records.contains(&own) {
                manifest.lock_records.push(own);
            }
        }
        let intent = crate::intent::SignIntent {
            manifest,
            slot: lock.target_slot_epoch,
            requester: lock.requester_pubkey_hex.trim().to_lowercase(),
            created_at: now(),
        };
        // Fail closed: what this Nostracle cannot show its peers, it does not sign
        // (Antigravity's review of PR 43).
        crate::intent::check_evidence(&intent, &ctx.own_hex).map_err(|e| {
            anyhow!(
                "cannot show the other Nostracles the evidence for slot {}: {e:#}; retry later",
                lock.target_slot_epoch
            )
        })?;
        use crate::intent::Outcome;
        use crate::storage::SlotEvidence;
        let own_evidence = SlotEvidence::of(&intent.manifest);
        // A peer alone says the slot was fenced while this Nostracle was away. A round with the
        // peers fences it here too, or leaves it unsigned for good.
        if let Some(claim) = storage.doubt_on(&req.vtxo_outpoint, lock.target_slot_epoch) {
            let slot = claim.key.slot;
            let err = self.settle_by_round(ctx, req, slot, None, &own_evidence);
            return Err(err.context(format!(
                "a peer says slot {slot} was fenced while this Nostracle was away"
            )));
        }
        // Committed for the other requester by a peer's intent: signing would refuse it, so do not
        // ask the peers. Two intents that crossed leave both Nostracles here; a round then picks
        // one requester. After it, this lock can only join that requester's `Cert_2`.
        if let Some(r) = storage.committed_requester(&req.vtxo_outpoint, lock.target_slot_epoch) {
            if !r.eq_ignore_ascii_case(lock.requester_pubkey_hex.trim()) {
                let slot = lock.target_slot_epoch;
                let reason = Some(crate::round::Reason::Requester);
                let err = self.settle_by_round(ctx, req, slot, reason, &own_evidence);
                return Err(err.context(format!(
                    "slot {slot} is committed for requester {r}; not signing it for {}",
                    lock.requester_pubkey_hex
                )));
            }
        }
        match self.peer_calls.intent_outcome(ctx, intent, now()) {
            Some(Outcome::Sign) => Ok(()),
            None | Some(Outcome::Wait) => Err(anyhow!(
                "asking the other Nostracles first (sign-intent); retry in a minute"
            )),
            // a round clears the earlier slot, or keeps it: then this Nostracle joins it
            Some(Outcome::Earlier {
                slot,
                requester,
                records,
            }) => {
                // The other requester's `Cert_2` on this very slot. This lock may join it; a round
                // picks one of the two, so a peer cannot hold up the signature by only showing it.
                if slot == lock.target_slot_epoch {
                    let mut both = own_evidence;
                    both.add(&SlotEvidence {
                        lock_records: records,
                        slot_attestations: vec![],
                    });
                    let reason = Some(crate::round::Reason::Requester);
                    let err = self.settle_by_round(ctx, req, slot, reason, &both);
                    return Err(err.context(format!(
                        "a peer holds slot {slot} for {requester}; not signing it for {}",
                        lock.requester_pubkey_hex
                    )));
                }
                Err(self
                    .settle_by_round(ctx, req, slot, None, &SlotEvidence::default())
                    .context(format!(
                        "a peer holds the earlier slot {slot} of this coin for {requester}"
                    )))
            }
            // the earliest slot wins, so the round is on that one
            Some(Outcome::Conflict(c)) => {
                let err = if c.slot == lock.target_slot_epoch {
                    let reason = Some(crate::round::Reason::Requester);
                    self.settle_by_round(ctx, req, c.slot, reason, &c.evidence)
                } else if c.slot < lock.target_slot_epoch {
                    self.settle_by_round(ctx, req, c.slot, None, &c.evidence)
                } else {
                    self.settle_by_round(ctx, req, lock.target_slot_epoch, None, &own_evidence)
                };
                Err(err.context(format!(
                    "a peer is committed to slot {} for {}",
                    c.slot, c.requester
                )))
            }
            Some(Outcome::Fenced { .. }) => Err(anyhow!(
                "the Nostracles fenced slot {}; not signing it",
                lock.target_slot_epoch
            )),
        }
    }

    /// Before the first signature for a coin: it must be onchain, see `chain`. Later requests are
    /// for the same transaction and only complete it.
    async fn check_onchain(&self, req: &dispute::DisputeRequest) -> Result<()> {
        if dispute::is_first_signature(&self.oracle_sk, req, now(), &self.oracle.storage)? {
            let locked = self
                .oracle
                .storage
                .get_dispute_lock(&req.vtxo_outpoint)
                .is_some();
            if crate::offchain::is_ark(req) && locked {
                // the release of the checkpoint of an Ark stage-1 lock
                self.chain.check_ark_offchain(req).await?;
            } else if crate::offchain::is_ark(req) {
                self.chain.check_ark(req).await?;
            } else {
                self.chain.check(req).await?;
            }
        }
        Ok(())
    }

    /// Handle an incoming v6 `request_exit` NIP-17 RPC: verify coin state & side authorization,
    /// lock `vtxo_outpoint -> target_slot_epoch`, reply privately, and publish `kind: 8882`.
    async fn handle_exit_request_wrap(
        &self,
        client: &Client,
        sender: PublicKey,
        mut rpc: blind::ExitRequestRpcRequest,
    ) -> Result<()> {
        let cur_code = rpc.params.currency.to_uppercase();
        let fiat_ok = self
            .cfg
            .pairs
            .iter()
            .any(|p| p.code().eq_ignore_ascii_case(&cur_code));
        let refuse = |error: String| blind::ExitRequestRpcResponse {
            msg_type: "p2pfiat-rpc-res".into(),
            req_id: rpc.req_id.clone(),
            ok: false,
            result: None,
            error: Some(error),
        };
        let reply = if !fiat_ok {
            refuse(format!("unsupported currency {cur_code}"))
        } else {
            let view = blind::manifest_view(&rpc.params);
            // one oracle time for the whole request, so lookups cannot move it
            let t = now();
            let existing = self.oracle.storage.get_exit_lock(&rpc.params.vtxo_outpoint);
            let unsigned = self
                .oracle
                .storage
                .get_dispute_lock(&rpc.params.vtxo_outpoint)
                .is_none();
            // a lock on another slot, or on this slot for the other party
            let new_slot = existing.as_ref().is_none_or(|ex| {
                ex.target_slot_epoch != rpc.params.target_slot_epoch
                    || !ex
                        .requester_pubkey_hex
                        .eq_ignore_ascii_case(rpc.params.requester_pubkey_hex.trim())
            });
            let lock_wanted = new_slot && rpc.params.slot_interval_secs > 0 && unsigned;
            // part C: slots that stand in the way until a round fences them
            let mut unsettled: Vec<u64> = vec![];
            // The peers' locks on this coin (draft 5, P2 and P5); read only for a new or moved
            // lock. `None`: unknown.
            let mut peer_locks = if lock_wanted {
                self.peer_exit_locks(client, &view).await
            } else {
                Some(vec![])
            };
            // Part C, B0: the peers' own coin views, read over the peer API in a task of its own
            // and used once they arrived; B1 catches what they miss. Also the records that came up
            // in rounds: a Nostracle without a lock on a fenced slot knows from them who asked for
            // it, and so who still has to wait (P5; Antigravity's review of PR 44).
            if let (true, Some(ctx)) = (lock_wanted, &self.peer_ctx) {
                let locks = peer_locks.get_or_insert_with(Vec::new);
                let mut records = self.peer_calls.peer_view_records(ctx, &view, t);
                let kept = self.oracle.storage.all_evidence(&view.vtxo_outpoint);
                for json in kept.into_values().flat_map(|e| e.lock_records) {
                    if let Ok(ev) = Event::from_json(&json) {
                        let author = ev.pubkey.to_hex();
                        if author != ctx.own_hex {
                            records.push((author, json));
                        }
                    }
                }
                for (peer, json) in records {
                    if locks.iter().any(|p| p.record_json == json) {
                        continue;
                    }
                    if let Some((slot, requester)) =
                        crate::intent::peer_lock_record(&view, &peer, &json)
                    {
                        let locked_at = Event::from_json(&json)
                            .map(|ev| blind::record_locked_at(&ev.content))
                            .unwrap_or(0);
                        locks.push(PeerLock {
                            oracle: peer,
                            slot,
                            requester,
                            locked_at,
                            record_json: json,
                        });
                    }
                }
            }
            // The peers' records for the requested slot may make a `Cert_2`, so this Nostracle
            // can join it late (draft 5, P3).
            // All of them: each valid record counts in a `Cert_2` (part C, 3.5).
            for p in peer_locks.iter().flatten() {
                if !rpc.params.lock_records.contains(&p.record_json) {
                    rpc.params.lock_records.push(p.record_json.clone());
                }
            }
            let own_hex = hex::encode(dispute::oracle_xonly(&self.oracle_sk).serialize());
            let cert_join = blind::cert_peers(
                &view,
                rpc.params.target_slot_epoch,
                &rpc.params.requester_pubkey_hex,
                &own_hex,
                &rpc.params.lock_records,
            )
            .len()
                >= blind::cert_size(rpc.params.oracle_quorum_threshold);
            let mut existing_slot = blind::SlotState::default();
            if let Some(ex) = existing.as_ref().filter(|_| lock_wanted) {
                existing_slot = self
                    .slot_state(
                        client,
                        &rpc.params,
                        ex.target_slot_epoch,
                        &ex.requester_pubkey_hex,
                        true,
                        peer_locks.as_deref(),
                        t,
                    )
                    .await;
                if existing_slot.by_round == Some(false)
                    && ex.target_slot_epoch < rpc.params.target_slot_epoch
                {
                    unsettled.push(ex.target_slot_epoch);
                }
            }
            // A peer's lock on an earlier slot counts as this Nostracle's own.
            let mut peer_slots: Vec<blind::PeerSlot> = vec![];
            for PeerLock {
                slot,
                requester: holder,
                ..
            } in peer_locks.iter().flatten()
            {
                let own = existing.as_ref().is_some_and(|ex| {
                    ex.target_slot_epoch == *slot
                        && ex.requester_pubkey_hex.eq_ignore_ascii_case(holder)
                });
                if *slot >= rpc.params.target_slot_epoch
                    || own
                    || peer_slots
                        .iter()
                        .any(|p| p.slot == *slot && p.requester.eq_ignore_ascii_case(holder))
                {
                    continue;
                }
                let state = self
                    .slot_state(
                        client,
                        &rpc.params,
                        *slot,
                        holder,
                        false,
                        peer_locks.as_deref(),
                        t,
                    )
                    .await;
                if state.by_round == Some(false) {
                    unsettled.push(*slot);
                }
                peer_slots.push(blind::PeerSlot {
                    slot: *slot,
                    requester: holder.clone(),
                    state,
                });
            }
            let announced = self
                .slot_price_state(&cur_code, rpc.params.target_slot_epoch)
                .await
                .0;
            // A Nostracle that was down when the slot was announced still joins it with a
            // `Cert_2`: it prices the slot from its peers' attestations after the grace.
            let known = match &self.peer_ctx {
                Some(ctx) if lock_wanted => self.knows_the_rounds(ctx, &view),
                _ => Ok(()),
            };
            let coin_res = if let Err(e) = known {
                Err(e)
            } else if new_slot && !announced && !cert_join {
                Err(anyhow!(
                    "this Nostracle publishes no price for slot {}",
                    rpc.params.target_slot_epoch
                ))
            } else if existing.as_ref().is_some_and(|ex| {
                !new_slot
                    || !cert_join
                        && !blind::may_replace_exit_lock(
                            ex,
                            &rpc.params.requester_pubkey_hex,
                            rpc.params.slot_interval_secs,
                            rpc.params.oracle_quorum_threshold,
                            existing_slot,
                            !unsigned,
                            t,
                        )
            }) {
                // a retry of the same slot, or a move that will be refused: no chain lookups. A
                // `Cert_2` join looks the coin up, so its Ark expiry matches its peers'.
                Ok(None)
            } else if crate::offchain::is_ark(&view) {
                self.chain.check_ark_expiry(&view).await
            } else {
                self.chain.check_l1_coin_exists(&view).await.map(|()| None)
            };
            // again: an absence may have begun during the lookup
            let coin_res = match (&self.peer_ctx, coin_res) {
                (Some(ctx), Ok(exp)) if lock_wanted => {
                    self.knows_the_rounds(ctx, &view).map(|()| exp)
                }
                (_, res) => res,
            };
            match coin_res {
                Ok(ark_exp) => match blind::evaluate_and_lock_exit_request_with_peer_state(
                    &self.oracle_sk,
                    &rpc.params,
                    t,
                    ark_exp,
                    &self.oracle.storage,
                    existing_slot,
                    &peer_slots,
                ) {
                    Ok(lock) => blind::ExitRequestRpcResponse {
                        msg_type: "p2pfiat-rpc-res".into(),
                        req_id: rpc.req_id.clone(),
                        ok: true,
                        result: Some(lock),
                        error: None,
                    },
                    Err(e) => {
                        let waits = self
                            .settle_for_exit(client, &view, &unsettled, peer_locks.as_deref())
                            .await;
                        refuse(match waits {
                            Some(w) => format!("{e:#}; {w:#}"),
                            None => format!("{e:#}"),
                        })
                    }
                },
                Err(e) => refuse(format!("{e:#}")),
            }
        };
        let reply_json = serde_json::to_string(&reply).unwrap_or_default();
        if let Err(e) = client.send_private_msg(sender, reply_json, []).await {
            log::warn!("exit request reply to {}: {e:#}", sender);
        }
        if let Some(lock) = &reply.result {
            self.publish_exit_request(client, &rpc.params, lock).await;
        }
        Ok(())
    }

    /// Part C: start the rounds that decide whether the coin may leave `slots`. `None` when part C
    /// is off, or no slot stands in the way. The caller looked the coin up, or holds it locked.
    async fn settle_for_exit(
        &self,
        client: &Client,
        view: &dispute::DisputeRequest,
        slots: &[u64],
        peer_locks: Option<&[PeerLock]>,
    ) -> Option<anyhow::Error> {
        let ctx = self.peer_ctx.as_ref()?;
        // only the terms this Nostracle locked, or terms that both parties signed
        let known = crate::intent::known_manifest_hash(&self.oracle.storage, &view.vtxo_outpoint);
        let hash = hex::encode(dispute::compute_manifest_hash_v6_fields(view));
        if known.is_some_and(|h| h != hash) || dispute::verify_manifest_signatures(view).is_err() {
            return None;
        }
        let mut last = None;
        // a few at a time: the peers take no more from one Nostracle
        for slot in slots
            .iter()
            .copied()
            .take(crate::rounds::MAX_STARTED_PER_COIN)
        {
            if self.oracle.storage.is_committed(&view.vtxo_outpoint, slot) {
                continue; // it stays: either party finishes it at its price (P4)
            }
            if ctx.rounds.running(&view.vtxo_outpoint, slot).is_some() {
                last = Some(anyhow!(
                    "the Nostracles are deciding on slot {slot}; retry in a few minutes"
                ));
                continue; // no relay reads for it again
            }
            // the prices on the relays, so a slot that a quorum priced is kept
            let mut at_slot = view.clone();
            at_slot.target_slot_epoch = slot;
            at_slot.slot_attestations.clear();
            let extra = crate::storage::SlotEvidence {
                lock_records: peer_locks
                    .into_iter()
                    .flatten()
                    .filter(|p| p.slot == slot)
                    .map(|p| p.record_json.clone())
                    .collect(),
                slot_attestations: self.supplement_slot_attestations(client, &at_slot).await,
            };
            last = Some(self.settle_by_round(ctx, view, slot, None, &extra));
        }
        last
    }

    /// Whether this Nostracle announced a price event for `slot` (so it will attest it at the
    /// slot), and whether it has attested it.
    async fn slot_price_state(&self, currency: &str, slot: u64) -> (bool, bool) {
        let Some(fiat) = Fiat::from_code(currency.trim()) else {
            return (false, false);
        };
        match self.oracle.storage.get_event(event_id(fiat, slot)).await {
            Ok(Some(d)) => (true, !d.signatures.is_empty()),
            _ => (false, false),
        }
    }

    /// The locks that quorum peers took on this coin, from their
    /// `kind: 8882` records that a party signed (`blind::peer_lock_record`). Read per author, so
    /// one peer's records cannot push another's out of a limit. `None` when too few relays are
    /// connected or a read fails.
    async fn peer_exit_locks(
        &self,
        client: &Client,
        req: &dispute::DisputeRequest,
    ) -> Option<Vec<PeerLock>> {
        if !enough_relays(client, self.cfg.min_working_relays).await {
            return None;
        }
        let own = hex::encode(dispute::oracle_xonly(&self.oracle_sk).serialize());
        let outpoint = req.vtxo_outpoint.trim().to_lowercase();
        let peers: HashSet<String> = req
            .oracle_pubkeys_hex
            .iter()
            .map(|p| p.trim().to_lowercase())
            .filter(|p| *p != own)
            .collect();
        let mut found: Vec<PeerLock> = vec![];
        for opk in peers {
            let Ok(author) = PublicKey::from_hex(&opk) else {
                continue;
            };
            let filter = Filter::new()
                .kind(Kind::Custom(blind::KIND_EXIT_REQUEST))
                .custom_tag(SingleLetterTag::lowercase(Alphabet::X), outpoint.clone())
                .author(author)
                .limit(25);
            let events = client
                .fetch_events(filter, Duration::from_secs(2))
                .await
                .ok()?;
            for ev in events.into_iter() {
                // a relay may return events of another author
                if ev.pubkey != author || ev.verify().is_err() {
                    continue;
                }
                if let Some((slot, requester)) = blind::lock_record_of(req, &opk, &ev.content) {
                    // one record per (peer, slot, requester), the latest: a record for the
                    // other party must not hide this one
                    let lock = PeerLock {
                        oracle: opk.clone(),
                        slot,
                        requester,
                        locked_at: blind::record_locked_at(&ev.content),
                        record_json: ev.as_json(),
                    };
                    match found.iter_mut().find(|p| {
                        p.oracle == lock.oracle
                            && p.slot == lock.slot
                            && p.requester == lock.requester
                    }) {
                        Some(p) if p.locked_at < lock.locked_at => *p = lock,
                        Some(_) => {}
                        None => found.push(lock),
                    }
                }
            }
        }
        Some(found)
    }

    /// What this Nostracle knows about `slot`, locked by `holder`, for `blind::may_move_slot`.
    /// Lookups only where the rule can use them: prices once no Nostracle may still attest the
    /// slot; locks once the slot and its fence are over for the counterparty, and 2 hours after
    /// the slot for the requester. `own`: this
    /// Nostracle holds the lock itself.
    #[allow(clippy::too_many_arguments)]
    async fn slot_state(
        &self,
        client: &Client,
        req: &blind::ExitRequest,
        slot: u64,
        holder: &str,
        own: bool,
        peer_locks: Option<&[PeerLock]>,
        t: u64,
    ) -> blind::SlotState {
        let mut state = blind::SlotState {
            committed: self.oracle.storage.is_committed(&req.vtxo_outpoint, slot),
            ..blind::SlotState::default()
        };
        if self.peer_ctx.is_some() {
            let fenced = self.oracle.storage.is_fenced(&req.vtxo_outpoint, slot);
            state.by_round = Some(fenced);
            return state;
        }
        let attest_closed = t
            >= slot
                .saturating_add(self.cfg.max_attest_delay_secs)
                .saturating_add(blind::SLOT_FENCE_SECS);
        if attest_closed {
            state.prices = self
                .count_slot_prices(
                    client,
                    &req.currency.to_uppercase(),
                    slot,
                    &req.oracle_pubkeys_hex,
                )
                .await;
        }
        let fence_over = t
            >= slot
                .saturating_add(req.slot_interval_secs)
                .saturating_add(blind::SLOT_FENCE_SECS);
        let counterparty = !req
            .requester_pubkey_hex
            .trim()
            .eq_ignore_ascii_case(holder.trim());
        let requester_may = t >= slot.saturating_add(blind::REQUESTER_REPLACE_AFTER_SECS);
        if (fence_over && counterparty) || requester_may {
            // a lock that fewer than the threshold took can never be signed by a quorum
            state.locks = peer_locks.map(|locks| locks_on_slot(locks, slot, holder, own));
        }
        if attest_closed || (fence_over && counterparty) || requester_may {
            // Draft 5, P5: a peer that signed the slot with a `Cert_2` and its prices refuses the
            // fence. Unknown: nothing may move.
            match self
                .peer_signed_slot(client, &blind::manifest_view(req), slot)
                .await
            {
                Some(signed) => state.signed = signed,
                None => {
                    state.prices = None;
                    state.locks = None;
                }
            }
        }
        state
    }

    /// How many quorum Nostracles priced `slot`: this one if it attested the slot, plus every peer
    /// whose valid `kind: 89` attestation the relays return. `None` when the relays cannot be read.
    async fn count_slot_prices(
        &self,
        client: &Client,
        currency: &str,
        slot: u64,
        oracle_pubkeys_hex: &[String],
    ) -> Option<usize> {
        let quorum: HashSet<String> = oracle_pubkeys_hex
            .iter()
            .map(|p| p.trim().to_lowercase())
            .collect();
        let mut priced = self
            .fetch_slot_attestations(
                client,
                currency,
                slot,
                &quorum,
                &HashSet::new(),
                self.cfg.min_working_relays,
            )
            .await?
            .into_iter()
            .map(|(opk, _)| opk)
            .collect::<HashSet<String>>();
        if self.slot_price_state(currency, slot).await.1 {
            priced.insert(hex::encode(
                dispute::oracle_xonly(&self.oracle_sk).serialize(),
            ));
        }
        Some(priced.intersection(&quorum).count())
    }

    /// Add all the peers' `kind: 8882` records that the relays hold (draft 5, P3). The dispute
    /// checks them: a record a requester leaves out cannot hide that a peer moved off a slot (P5).
    async fn supplement_lock_records(&self, client: &Client, req: &mut dispute::DisputeRequest) {
        if self
            .oracle
            .storage
            .get_exit_lock(&req.vtxo_outpoint)
            .is_none()
        {
            return;
        }
        for p in self
            .peer_exit_locks(client, req)
            .await
            .into_iter()
            .flatten()
        {
            if !req.lock_records.contains(&p.record_json) {
                req.lock_records.push(p.record_json);
            }
        }
    }

    /// Whether a quorum peer's `kind: 8881` record shows a signature for `slot` backed by a
    /// `Cert_2` and the slot's prices (`blind::peer_signed_slot`). `None` when the relays cannot
    /// be read.
    async fn peer_signed_slot(
        &self,
        client: &Client,
        req: &dispute::DisputeRequest,
        slot: u64,
    ) -> Option<bool> {
        if !enough_relays(client, self.cfg.min_working_relays).await {
            return None;
        }
        let own = hex::encode(dispute::oracle_xonly(&self.oracle_sk).serialize());
        let outpoint = req.vtxo_outpoint.trim().to_lowercase();
        for opk in req
            .oracle_pubkeys_hex
            .iter()
            .map(|p| p.trim().to_lowercase())
        {
            if opk == own {
                continue;
            }
            let Ok(author) = PublicKey::from_hex(&opk) else {
                continue;
            };
            let filter = Filter::new()
                .kind(Kind::Custom(dispute::KIND_DISPUTE_SIGNATURE))
                .custom_tag(SingleLetterTag::lowercase(Alphabet::X), outpoint.clone())
                .author(author)
                .limit(25);
            let events = client
                .fetch_events(filter, Duration::from_secs(2))
                .await
                .ok()?;
            if events.into_iter().any(|ev| {
                ev.pubkey == author
                    && ev.verify().is_ok()
                    && blind::peer_signed_slot(req, &opk, &ev.content, slot)
            }) {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Add the attestations for the slot that the requester left out (P1: it never picks a
    /// subset): this Nostracle's own from its storage, the peers' from the peers themselves
    /// (part C4), and what is then still missing from the Nostr relays.
    async fn supplement_slot_attestations(
        &self,
        client: &Client,
        req: &dispute::DisputeRequest,
    ) -> Vec<blind::SlotAttestationProof> {
        let storage = &self.oracle.storage;
        if let Some(frozen) = storage.get_frozen_slot(&frozen_key_of(req)) {
            return frozen; // fixed: nothing to look for
        }
        let mut proofs = req.slot_attestations.clone();
        if req.target_slot_epoch == 0 || proofs.len() >= req.oracle_pubkeys_hex.len() {
            return proofs;
        }
        let Some(fiat) = Fiat::from_code(req.currency.trim()) else {
            return proofs;
        };
        let mut present: HashSet<String> = HashSet::new();
        for p in &proofs {
            if let Ok(ann_ev) = Event::from_json(&p.announcement_event_json) {
                if let Ok(ann) = nip88::verify_announcement(&ann_ev) {
                    present.insert(hex::encode(ann.oracle_public_key.serialize()).to_lowercase());
                }
            }
        }
        let quorum: HashSet<String> = req
            .oracle_pubkeys_hex
            .iter()
            .map(|s| s.trim().to_lowercase())
            .collect();
        let slot = req.target_slot_epoch;
        let own = hex::encode(dispute::oracle_xonly(&self.oracle_sk).serialize());
        let mut direct = vec![];
        if let Some(p) = blind::own_slot_proof(storage, fiat, slot) {
            direct.push((own, p));
        }
        // not for a coin that is signed already: that payout is fixed
        let signed = storage.get_dispute_lock(&req.vtxo_outpoint).is_some();
        if let Some(ctx) = self.peer_ctx.as_ref().filter(|_| !signed) {
            direct.extend(self.peer_calls.peer_prices(ctx, req, slot, now()).0);
        }
        for (author, proof) in direct {
            if quorum.contains(&author) && present.insert(author) {
                proofs.push(proof);
            }
        }
        if present.is_superset(&quorum) {
            return proofs; // nothing left to look for
        }
        if let Some(found) = self
            .fetch_slot_attestations(client, fiat.code(), slot, &quorum, &present, 1)
            .await
        {
            proofs.extend(found.into_iter().map(|(_, p)| p));
        }
        proofs
    }

    /// P1: after the grace a slot is priced with the attestations this Nostracle knows. First ask
    /// the peers, for at most Δ, so it does not leave out one that a peer has. Adds what they
    /// showed while `supplement_slot_attestations` read the relays.
    fn knows_the_prices(&self, req: &mut dispute::DisputeRequest) -> Result<()> {
        let Some(ctx) = &self.peer_ctx else {
            return Ok(());
        };
        let slot = req.target_slot_epoch;
        let storage = &self.oracle.storage;
        if req.slot_attestations.len() >= req.oracle_pubkeys_hex.len()
            || storage.get_dispute_lock(&req.vtxo_outpoint).is_some()
            || storage.get_frozen_slot(&frozen_key_of(req)).is_some()
        {
            return Ok(()); // all of them, or the set is fixed already
        }
        let (shown, wait) = self.peer_calls.peer_prices(ctx, req, slot, now());
        anyhow::ensure!(
            !wait,
            "asking the other Nostracles for their price of slot {slot}; retry in a minute"
        );
        let quorum = &req.oracle_pubkeys_hex;
        let here: HashSet<String> = req
            .slot_attestations
            .iter()
            .filter_map(|p| blind::slot_proof_price(&req.currency, slot, quorum, p).ok())
            .map(|(author, _)| author)
            .collect();
        let late = shown.into_iter().filter(|(a, _)| !here.contains(a));
        req.slot_attestations.extend(late.map(|(_, p)| p));
        Ok(())
    }

    /// See the free function `fetch_slot_attestations`. `min_relays`: how many connected relays
    /// make "not found" count; 1 when the result only adds proofs.
    async fn fetch_slot_attestations(
        &self,
        client: &Client,
        currency: &str,
        slot: u64,
        quorum: &HashSet<String>,
        skip: &HashSet<String>,
        min_relays: usize,
    ) -> Option<Vec<(String, blind::SlotAttestationProof)>> {
        fetch_slot_attestations(
            client,
            currency,
            slot,
            quorum,
            skip,
            self.cfg.max_attest_delay_secs,
            min_relays,
        )
        .await
    }

    /// Make a Phase-1 exit request lock public on Nostr (`kind: 8882`, `#x: outpoint`).
    async fn publish_exit_request(
        &self,
        client: &Client,
        req: &blind::ExitRequest,
        lock: &blind::ExitRequestLock,
    ) {
        let (outpoint, content) = blind::exit_request_record(req, lock);
        // per requester: a lock that moved to the other party on its slot is published again
        let key = format!(
            "{outpoint}|{}|{}",
            lock.target_slot_epoch, lock.requester_pubkey_hex
        );
        if self.published_exit_reqs.borrow().contains(&key) {
            return;
        }
        // part C: kept per coin, to serve peers directly (`GET /v1/coins`); signed once
        let record_key = format!(
            "8882|{}|{}",
            lock.target_slot_epoch, lock.requester_pubkey_hex
        );
        let ev = match self
            .oracle
            .storage
            .coin_record(&lock.vtxo_outpoint, &record_key)
            .and_then(|j| Event::from_json(j).ok())
        {
            Some(kept) => Ok(kept),
            None => EventBuilder::new(Kind::Custom(blind::KIND_EXIT_REQUEST), content)
                .tag(Tag::custom(TagKind::custom("x"), [outpoint]))
                .sign_with_keys(&self.oracle.nostr_keys()),
        };
        match ev {
            Ok(ev) => {
                if let Err(e) = self.oracle.storage.keep_coin_record(
                    &lock.vtxo_outpoint,
                    &blind::manifest_view(req),
                    &record_key,
                    &ev.as_json(),
                ) {
                    log::warn!("keep exit request record: {e}");
                }
                if !self.send(client, &ev).await.is_empty() {
                    self.published_exit_reqs.borrow_mut().insert(key);
                }
            }
            Err(e) => log::warn!("exit request record: {e}"),
        }
    }

    /// This Nostracle's `kind: 8882` record for its lock of `outpoint`, as signed Nostr event JSON.
    fn own_lock_record(&self, outpoint: &str) -> Option<String> {
        let lock = self.oracle.storage.get_exit_lock(outpoint)?;
        let (outpoint, content) = blind::lock_record(&lock);
        EventBuilder::new(Kind::Custom(blind::KIND_EXIT_REQUEST), content)
            .tag(Tag::custom(TagKind::custom("x"), [outpoint]))
            .sign_with_keys(&self.oracle.nostr_keys())
            .ok()
            .map(|ev| ev.as_json())
    }

    /// Make a dispute signature public, see `dispute::signature_record`. Returns `true` if already
    /// published or accepted by at least one relay.
    async fn publish_signature(
        &self,
        client: &Client,
        req: &dispute::DisputeRequest,
        res: &dispute::DisputeResponse,
    ) -> bool {
        // Draft 5, P5: a v6+ record carries this Nostracle's own lock record too, so its peers
        // see the whole `Cert_2` and either party can finish the slot from it (P4).
        let mut req = req.clone();
        if req.manifest_version >= 6 {
            if let Some(own) = self.own_lock_record(&req.vtxo_outpoint) {
                if !req.lock_records.contains(&own) {
                    req.lock_records.push(own);
                }
            }
        }
        let req = &req;
        let (outpoint, content) = dispute::signature_record(req, res);
        let stage_tag = if crate::offchain::is_ark(req) && !res.ck_signature_hex.is_empty() {
            "ck"
        } else {
            "ark"
        };
        let key = format!("{outpoint}|{}|{stage_tag}", res.leaf_hash_hex);
        if self.published_sigs.borrow().contains(&key) {
            return true;
        }
        let record_key = format!("8881|{}|{stage_tag}", res.leaf_hash_hex);
        let ev = match self
            .oracle
            .storage
            .coin_record(&req.vtxo_outpoint, &record_key)
            .and_then(|j| Event::from_json(j).ok())
        {
            Some(kept) => Ok(kept),
            None => EventBuilder::new(Kind::Custom(dispute::KIND_DISPUTE_SIGNATURE), content)
                .tag(Tag::custom(TagKind::custom("x"), [outpoint]))
                .sign_with_keys(&self.oracle.nostr_keys()),
        };
        match ev {
            Ok(ev) => {
                if let Err(e) = self.oracle.storage.keep_coin_record(
                    &req.vtxo_outpoint,
                    req,
                    &record_key,
                    &ev.as_json(),
                ) {
                    log::warn!("keep dispute signature record: {e}");
                }
                if !self.send(client, &ev).await.is_empty() {
                    self.published_sigs.borrow_mut().insert(key);
                    return true;
                }
                false
            }
            Err(e) => {
                log::warn!("dispute signature record: {e}");
                false
            }
        }
    }

    /// Send a NIP-17 private message; succeeds once a relay accepted it.
    async fn send_dm(&self, to: PublicKey, msg: &BuyerMessage) -> Result<()> {
        let client = self.nostr.as_ref().ok_or_else(|| anyhow!("no relays"))?;
        let out = client
            .send_private_msg(to, serde_json::to_string(msg)?, [])
            .await?;
        tokio::time::sleep(SEND_SPACING).await;
        anyhow::ensure!(!out.success.is_empty(), "no relay accepted the message");
        Ok(())
    }
}

fn payment(zap: &VerifiedZap, event_id: Option<String>, t: u64, status: PaymentStatus) -> Payment {
    Payment {
        payment_hash: zap.payment_hash.clone(),
        buyer: zap.buyer.to_hex(),
        event_id,
        sats: zap.sats,
        created_at: t,
        status,
    }
}

/// Health summary for monitoring, computed from the db without the key.
#[derive(Debug, serde::Serialize)]
pub struct Status {
    pub healthy: bool,
    pub problems: Vec<String>,
    pub last_tick_age_secs: Option<u64>,
    pub next_nonce_index: u32,
    pub events_live: usize,
    pub announced_not_published: usize,
    pub overdue_unattested: Vec<String>,
    pub attested_not_published: Vec<String>,
    /// Every event missed in the archive window (kept for a week), for the record.
    pub missed: Vec<String>,
    /// Missed events that matured within [`RECENT_MISS_SECS`]: only these make it unhealthy.
    pub missed_recent: Vec<String>,
    pub latest_announced_maturity: Option<u64>,
    pub payments_pending: usize,
    pub deliveries_overdue: Vec<String>,
    /// Paid, but rejected or undeliverable: consider refunding these.
    pub refunds_to_review: Vec<String>,
}

/// A missed event marks the oracle unhealthy only this long after its maturity. Misses stay in
/// `missed` for the whole archive window, but an outage that is over should not keep the
/// container's healthcheck failing for a week.
pub const RECENT_MISS_SECS: u64 = 3600;

/// The missed events whose maturity is within [`RECENT_MISS_SECS`] of `now`. The maturity comes
/// from the stored event, else from a `<series>-<unix time>` id; a miss of unknown age is not
/// counted (it is still listed in `missed`).
pub fn recent_misses(
    missed: &[String],
    maturity_of: &dyn Fn(&str) -> Option<u64>,
    now: u64,
) -> Vec<String> {
    missed
        .iter()
        .filter(|id| {
            let m = maturity_of(id)
                .or_else(|| id.rsplit_once('-').and_then(|(_, t)| t.parse::<u64>().ok()));
            m.is_some_and(|m| m <= now && now - m <= RECENT_MISS_SECS)
        })
        .cloned()
        .collect()
}

pub fn status(cfg: &Config) -> Result<Status> {
    let t = now();
    let st = FileStorage::open(&cfg.db_file)?;
    let last_tick = std::fs::read_to_string(heartbeat_path(cfg))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let events = st.list_events();
    let mut s = Status {
        healthy: true,
        problems: vec![],
        last_tick_age_secs: last_tick.map(|lt| t.saturating_sub(lt)),
        next_nonce_index: st.next_nonce_index(),
        events_live: events.len(),
        announced_not_published: 0,
        overdue_unattested: vec![],
        attested_not_published: vec![],
        missed: st.missed(),
        missed_recent: vec![],
        latest_announced_maturity: events.iter().map(maturity).max(),
        payments_pending: 0,
        deliveries_overdue: vec![],
        refunds_to_review: vec![],
    };
    for p in st.payments() {
        match &p.status {
            PaymentStatus::Pending => {
                s.payments_pending += 1;
                let signed = p.event_id.as_ref().is_some_and(|id| {
                    events
                        .iter()
                        .any(|e| e.event_id == *id && !e.signatures.is_empty())
                });
                if signed {
                    s.deliveries_overdue.push(p.payment_hash.clone());
                }
            }
            PaymentStatus::Rejected(why) | PaymentStatus::Failed(why) => {
                s.refunds_to_review
                    .push(format!("{} ({} sats): {why}", p.payment_hash, p.sats));
            }
            _ => {}
        }
    }
    for ev in &events {
        let rec = st.nostr_record(&ev.event_id);
        if rec.announcement_acks < cfg.min_relay_acks {
            s.announced_not_published += 1;
        }
        let m = maturity(ev);
        // grace: one tick plus a minute for price fetching
        if ev.signatures.is_empty()
            && t > m + cfg.tick_secs + 60
            && !s.missed.contains(&ev.event_id)
        {
            s.overdue_unattested.push(ev.event_id.clone());
        }
        if !ev.signatures.is_empty()
            && attestation_is_public(cfg, m, t)
            && rec.attestation_acks < cfg.min_relay_acks
        {
            s.attested_not_published.push(ev.event_id.clone());
        }
    }
    match s.last_tick_age_secs {
        None => s.problems.push("no heartbeat: oracle never ran".into()),
        Some(a) if a > 3 * cfg.tick_secs + 60 => s.problems.push(format!("last tick {a}s ago")),
        _ => {}
    }
    if !s.overdue_unattested.is_empty() {
        s.problems.push(format!(
            "{} events overdue for attestation",
            s.overdue_unattested.len()
        ));
    }
    if !s.attested_not_published.is_empty() {
        s.problems.push(format!(
            "{} attestations not yet on {} relays",
            s.attested_not_published.len(),
            cfg.min_relay_acks
        ));
    }
    let soon_unpublished = events
        .iter()
        .filter(|e| maturity(e) <= t + 86400)
        .filter(|e| st.nostr_record(&e.event_id).announcement_acks < cfg.min_relay_acks)
        .count();
    if soon_unpublished > 0 {
        s.problems.push(format!(
            "{soon_unpublished} announcements maturing within 24h not yet on {} relays",
            cfg.min_relay_acks
        ));
    }
    if !s.deliveries_overdue.is_empty() {
        s.problems.push(format!(
            "{} paid attestations not delivered",
            s.deliveries_overdue.len()
        ));
    }
    s.missed_recent = recent_misses(
        &s.missed,
        &|id| events.iter().find(|e| e.event_id == id).map(maturity),
        t,
    );
    if !s.missed_recent.is_empty() {
        s.problems.push(format!(
            "{} missed events in the last {}s",
            s.missed_recent.len(),
            RECENT_MISS_SECS
        ));
    }
    let max_h = cfg.series.iter().map(|x| x.horizon_secs).max().unwrap_or(0);
    if let Some(latest) = s.latest_announced_maturity {
        let min_i = cfg
            .series
            .iter()
            .map(|x| x.interval_secs)
            .max()
            .unwrap_or(0);
        if latest + min_i + 3600 < t + max_h {
            s.problems.push("announcement horizon not covered".into());
        }
    }
    s.healthy = s.problems.is_empty();
    Ok(s)
}

/// How many quorum Nostracles locked the coin to `slot` for `holder`: the peers in `locks` plus
/// this one if `own`. Locks for the other party do not count: a `Cert_2` needs one requester, so
/// they cannot make a slot signable (draft 5, P3 and P5).
fn locks_on_slot(locks: &[PeerLock], slot: u64, holder: &str, own: bool) -> usize {
    // only a peer's latest records count here: this only decides whether a round may start
    // (part C, 3.5); a `Cert_2` counts every valid record (`blind::cert_peers`)
    let mut latest: HashMap<&str, u64> = HashMap::new();
    for p in locks {
        let at = latest.entry(p.oracle.as_str()).or_insert(p.locked_at);
        *at = (*at).max(p.locked_at);
    }
    let peers: HashSet<&str> = locks
        .iter()
        .filter(|p| {
            p.slot == slot
                && p.requester.eq_ignore_ascii_case(holder.trim())
                && latest.get(p.oracle.as_str()) == Some(&p.locked_at)
        })
        .map(|p| p.oracle.as_str())
        .collect();
    peers.len() + usize::from(own)
}

/// A peer's lock on a coin, from its `kind: 8882` record (`blind::lock_record_of`).
#[derive(Debug, Clone)]
struct PeerLock {
    oracle: String,
    slot: u64,
    /// The party whose request the peer locked.
    requester: String,
    /// The record itself, as Nostr event JSON: part of a `Cert_2` (draft 5, P3).
    record_json: String,
    /// When the peer took the lock, as its record says: only a peer's latest records count.
    locked_at: u64,
}

/// Whether enough relays are connected to take "not found" as "does not exist":
/// `min_working_relays`, or all configured relays when fewer are configured, and at least one.
pub async fn enough_relays(client: &Client, min_working_relays: usize) -> bool {
    let relays = client.relays().await;
    let connected = relays.values().filter(|r| r.is_connected()).count();
    connected >= min_working_relays.min(relays.len()).max(1)
}

/// The key of the price set that is frozen for the slot of `req`.
fn frozen_key_of(req: &dispute::DisputeRequest) -> String {
    let (quorum, k) = (&req.oracle_pubkeys_hex, req.oracle_quorum_threshold);
    blind::frozen_slot_key(&req.currency, req.target_slot_epoch, quorum, k)
}

/// Valid `kind: 88` + `kind: 89` pairs for `slot` from the relays, one per oracle of `quorum`
/// that is not in `skip`, as `(oracle_pubkey_hex, proof)`. `None` when fewer relays are
/// connected than `min_working_relays`, or a read fails: then nothing proves a price is missing.
///
/// Each oracle's attestations are read by author and within the time it may attest the slot,
/// so events of other authors, or the oracle's many announcements of later events, cannot push
/// them out of a limit. The announcements are then read by id.
pub async fn fetch_slot_attestations(
    client: &Client,
    currency: &str,
    slot: u64,
    quorum: &HashSet<String>,
    skip: &HashSet<String>,
    max_attest_delay_secs: u64,
    min_working_relays: usize,
) -> Option<Vec<(String, blind::SlotAttestationProof)>> {
    let fiat = Fiat::from_code(currency.trim())?;
    let expected_event_id = format!("{}-{}", fiat.pair(), slot);
    if !enough_relays(client, min_working_relays).await {
        return None;
    }
    let until = slot
        .saturating_add(max_attest_delay_secs)
        .saturating_add(600);
    let mut found: Vec<(String, blind::SlotAttestationProof)> = vec![];
    for opk in quorum.iter().filter(|p| !skip.contains(*p)) {
        let Ok(author) = PublicKey::from_hex(opk) else {
            continue;
        };
        let att_filter = Filter::new()
            .kind(Kind::Custom(nip88::KIND_ATTESTATION))
            .author(author)
            .since(Timestamp::from(slot.saturating_sub(60)))
            .until(Timestamp::from(until))
            .limit(500);
        let atts = client
            .fetch_events(att_filter, Duration::from_secs(2))
            .await
            .ok()?;
        let ids: HashSet<EventId> = atts
            .iter()
            .flat_map(|ev| nip88::tag_values(ev, "e"))
            .filter_map(|t| t.first().and_then(|h| EventId::from_hex(h).ok()))
            .collect();
        if ids.is_empty() {
            continue;
        }
        let ann_filter = Filter::new()
            .kind(Kind::Custom(nip88::KIND_ANNOUNCEMENT))
            .author(author)
            .ids(ids);
        let anns = client
            .fetch_events(ann_filter, Duration::from_secs(2))
            .await
            .ok()?;
        let mut matched: HashMap<EventId, (Event, kormir::OracleAnnouncement)> = HashMap::new();
        for ev in anns.into_iter() {
            if let Ok(ann) = nip88::verify_announcement(&ev) {
                if ann.oracle_event.event_id == expected_event_id
                    && ann.oracle_event.event_maturity_epoch as u64 == slot
                    && hex::encode(ann.oracle_public_key.serialize()).to_lowercase() == *opk
                {
                    matched.insert(ev.id, (ev, ann));
                }
            }
        }
        'att: for att_ev in atts.into_iter() {
            for e_tag in nip88::tag_values(&att_ev, "e") {
                let Some(ann_id) = e_tag.first().and_then(|h| EventId::from_hex(h).ok()) else {
                    continue;
                };
                let Some((ann_ev, ann)) = matched.get(&ann_id) else {
                    continue;
                };
                if nip88::verify_attestation(&att_ev, ann_ev, ann).is_ok() {
                    found.push((
                        opk.clone(),
                        blind::SlotAttestationProof {
                            announcement_event_json: ann_ev.as_json(),
                            attestation_event_json: att_ev.as_json(),
                        },
                    ));
                    break 'att;
                }
            }
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blind::tests::{make_slot_proof, make_v6_exit_request, sk, xhex};

    /// N1 as a `Service` with part C on, its coin locked for a slot whose grace is over, the
    /// request to sign it, and the prices of N1, N2 and N3.
    async fn priced_service(
        dir: &std::path::Path,
    ) -> (
        Service,
        dispute::DisputeRequest,
        Vec<blind::SlotAttestationProof>,
    ) {
        let (key, db) = (dir.join("key"), dir.join("db.json"));
        std::fs::write(&key, hex::encode(sk(0x21).secret_bytes())).unwrap();
        std::fs::write(&db, r#"{"next_nonce_index":0,"events":{}}"#).unwrap();
        let onion = format!("http://{}.onion", "a".repeat(56));
        let cfg: Config = toml::from_str(&format!(
            r#"
            key_file = {key:?}
            db_file = {db:?}
            relays = ["ws://127.0.0.1:1"]
            pairs = ["EUR"]
            nostr_feeds = {{ enabled = false }}
            [[series]]
            interval_secs = 3600
            horizon_secs = 14400
            [peer_api]
            listen = "127.0.0.1:0"
            tor_socks = "socks5h://127.0.0.1:1"
            onion_address = "{onion}""#
        ))
        .unwrap();
        let svc = Service::new(cfg, false).await.unwrap();
        let slot = (now() - 4_800) / 600 * 600;
        let opened = slot - 43_200;
        let exit = make_v6_exit_request("short", "EUR", 0x33, opened, opened + 600, slot).0;
        let st = &svc.oracle.storage;
        blind::evaluate_and_lock_exit_request(&sk(0x21), &exit, slot - 60, None, st).unwrap();
        let mut req = blind::manifest_view(&exit);
        // what `handle_exit_request_wrap` keeps, so the contract is known
        st.keep_coin_record(&req.vtxo_outpoint, &req, "8882|0|", "{}")
            .unwrap();
        req.target_slot_epoch = slot;
        let mut all = vec![];
        for (n, p) in [(0x21, 60_000), (0x22, 60_100), (0x23, 59_900)] {
            all.push(make_slot_proof(n, Fiat::Eur, slot, p).await);
        }
        (svc, req, all)
    }

    /// A frozen slot and a signed coin are fixed: the peers are not asked for their prices.
    #[tokio::test(flavor = "current_thread")]
    async fn a_fixed_price_asks_no_peer() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, mut req, all) = priced_service(dir.path()).await;
        let st = &svc.oracle.storage;
        let client = Client::default();
        req.slot_attestations = all[2..].to_vec();
        st.freeze_slot(&frozen_key_of(&req), all[..2].to_vec())
            .unwrap();
        let found = svc.supplement_slot_attestations(&client, &req).await;
        assert_eq!(found, all[..2]);
        svc.knows_the_prices(&mut req).unwrap();
        assert_eq!(svc.peer_calls.slots_asked(), 0);

        let dir = tempfile::tempdir().unwrap();
        let (svc, mut req, _) = priced_service(dir.path()).await;
        let signed: dispute::DisputeResponse = serde_json::from_value(serde_json::json!({
            "contract_id": "", "oracle_pubkey_hex": "", "currency": "EUR",
            "live_spot_price": 60_000.0, "user_payout_sats": 1, "lp_payout_sats": 1,
            "bounty_sats": 0, "accrued_fiat": 0.0, "sighash_hex": "", "signature_hex": "",
        }))
        .unwrap();
        let st = &svc.oracle.storage;
        st.record_dispute_lock(&req.vtxo_outpoint, signed).unwrap();
        svc.supplement_slot_attestations(&client, &req).await;
        svc.knows_the_prices(&mut req).unwrap();
        assert_eq!(svc.peer_calls.slots_asked(), 0);
    }

    /// The peers are asked before two prices are used, and what they show is used, also when it
    /// arrived after the attestations were collected.
    #[tokio::test(flavor = "current_thread")]
    async fn a_price_that_arrives_late_is_not_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let (mut svc, mut req, all) = priced_service(dir.path()).await;
        // both peers have a price; N3's reaches N1 through the set that N2 froze
        let n2 = FileStorage::open(dir.path().join("n2.json")).unwrap();
        n2.freeze_slot(&frozen_key_of(&req), all[1..].to_vec())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = crate::peer_api::ApiState::new(n2, sk(0x22));
        tokio::spawn(async move { axum::serve(listener, crate::peer_api::router(state)).await });
        let ctx = svc.peer_ctx.as_mut().unwrap();
        ctx.http = reqwest::Client::new();
        ctx.overrides = [(xhex(0x22), url)].into();
        // N3 answers N1 that it has no price
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let n3 = format!("http://{}", other.local_addr().unwrap());
        let n3_store = FileStorage::open(dir.path().join("n3.json")).unwrap();
        let state = crate::peer_api::ApiState::new(n3_store, sk(0x23));
        tokio::spawn(async move { axum::serve(other, crate::peer_api::router(state)).await });
        ctx.overrides.insert(xhex(0x23), n3);

        // the relays gave N1 and N2
        req.slot_attestations = all[..2].to_vec();
        let err = svc.knows_the_prices(&mut req).unwrap_err();
        assert!(format!("{err:#}").contains("asking the other"), "{err:#}");
        for _ in 0..100 {
            if svc.knows_the_prices(&mut req).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(req.slot_attestations, all);
    }

    #[test]
    fn publish_handles_new_prices_before_old_rebroadcasts() {
        let t = 1_000_000;
        // two days old, just matured, maturing soon, far ahead
        let mut ms = vec![t - 2 * 86_400, t - 600, t + 1_200, t + 3 * 86_400];
        ms.sort_by_key(|m| publish_rank(*m, t));
        assert_eq!(ms, vec![t - 600, t + 1_200, t - 2 * 86_400, t + 3 * 86_400]);
    }

    #[test]
    fn slot_locks_count_per_requester() {
        let lock = |oracle: &str, slot: u64, requester: &str| PeerLock {
            oracle: oracle.into(),
            slot,
            requester: requester.into(),
            record_json: String::new(),
            locked_at: 100,
        };
        let locks = vec![
            lock("n3", 600, "lp"),
            lock("n3", 600, "LP"),
            lock("n2", 600, "user"),
            lock("n2", 1_200, "user"),
        ];
        // N3's lock for the LP does not lift the user's slot to a quorum (Antigravity, PR 39).
        assert_eq!(locks_on_slot(&locks, 600, "user", true), 2);
        assert_eq!(locks_on_slot(&locks, 600, "user", false), 1);
        assert_eq!(locks_on_slot(&locks, 600, "lp", false), 1);
        assert_eq!(locks_on_slot(&locks, 1_800, "user", true), 1);

        // Only a peer's latest records count, as in a `Cert_2` (Antigravity's review of PR 40):
        // N3's later lock on 1_200 makes its lock on 600 stale.
        let mut moved = locks.clone();
        moved.push(PeerLock {
            locked_at: 200,
            ..lock("n3", 1_200, "user")
        });
        assert_eq!(locks_on_slot(&moved, 600, "lp", true), 1);
        assert_eq!(locks_on_slot(&moved, 600, "user", true), 2);
        // N2's two records share one `locked_at`, so both count (an honest peer never does that)
        assert_eq!(locks_on_slot(&moved, 1_200, "user", false), 2);
    }

    #[test]
    fn only_recent_misses_count_against_health() {
        let now = 1_796_760_000;
        let missed: Vec<String> = vec![
            "btcusd-1796744400".into(),      // 4.4 h ago: listed, not counted
            format!("btcusd-{}", now - 600), // 10 min ago: counted
            format!("btceur-{}", now - RECENT_MISS_SECS), // exactly 1 h ago: counted
            "custom-event".into(),           // unknown age: not counted
            "stored".into(),                 // age from the stored event
        ];
        let stored = |id: &str| (id == "stored").then_some(now - 60);
        assert_eq!(
            recent_misses(&missed, &stored, now),
            vec![
                format!("btcusd-{}", now - 600),
                format!("btceur-{}", now - RECENT_MISS_SECS),
                "stored".to_string()
            ]
        );
        assert!(recent_misses(&missed, &|_| None, now + 2 * RECENT_MISS_SECS).is_empty());
    }

    #[test]
    fn maturities_are_aligned_and_future() {
        let ms = upcoming_maturities(7_250, 3600, 3 * 3600);
        assert_eq!(ms, vec![10_800, 14_400, 18_000]);
        // exactly on a boundary: that boundary is not "upcoming"
        assert_eq!(upcoming_maturities(3600, 3600, 3600), vec![7200]);
    }

    #[test]
    fn series_union_dedups_shared_maturities() {
        let mut cfg: Config = toml::from_str(
            r#"relays = ["wss://a"]
            min_relay_acks = 1"#,
        )
        .unwrap();
        cfg.series = vec![
            crate::config::Series {
                interval_secs: 3600,
                horizon_secs: 86400,
            },
            crate::config::Series {
                interval_secs: 86400,
                horizon_secs: 3 * 86400,
            },
        ];
        let t = 86400 * 100 + 10; // just after midnight
        let ms = all_maturities(&cfg, t);
        assert_eq!(ms.len(), 24 + 2); // 24 hourly (incl. next midnight) + 2 more daily
        assert!(ms.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn old_nostr_records_still_load() {
        let r: crate::storage::NostrRecord = serde_json::from_str(
            r#"{"announcement":null,"announcement_acks":3,"attestation":null,"attestation_acks":0,"last_broadcast":7}"#,
        )
        .unwrap();
        assert_eq!((r.announcement_acks, r.last_broadcast), (3, 7));
        assert!(r.announcement_accepted.is_empty());
    }

    #[test]
    fn event_ids() {
        assert_eq!(event_id(Fiat::Eur, 1_763_650_800), "btceur-1763650800");
    }

    #[tokio::test]
    async fn incoming_does_not_block_when_work_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("oracle.key");
        let db_file = dir.path().join("events.json");
        let sk = kormir::bitcoin::secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap();
        std::fs::write(&key_file, hex::encode(sk.secret_bytes())).unwrap();
        let st = FileStorage::open(&db_file).unwrap();
        st.save().unwrap();

        let mut cfg: Config = toml::from_str(
            r#"relays = ["wss://a"]
            min_relay_acks = 1"#,
        )
        .unwrap();
        cfg.key_file = key_file;
        cfg.db_file = db_file;

        let mut svc = Service::new(cfg, false).await.unwrap();
        let zapper_keys = Keys::generate();
        svc.zapper = Some(zapper_keys.public_key());

        let _held = svc.work.lock().await;

        tokio::time::timeout(Duration::from_millis(200), svc.scan_incoming())
            .await
            .expect("scan_incoming must not block while work is held");

        let zap = EventBuilder::new(Kind::ZapReceipt, "")
            .sign_with_keys(&zapper_keys)
            .unwrap();
        let note = RelayPoolNotification::Event {
            relay_url: RelayUrl::parse("wss://a").unwrap(),
            subscription_id: SubscriptionId::new("sub"),
            event: Box::new(zap),
        };
        tokio::time::timeout(Duration::from_millis(200), svc.handle_notification(note))
            .await
            .expect("handle_notification must not block on zap receipt while work is held")
            .unwrap();
    }
}
