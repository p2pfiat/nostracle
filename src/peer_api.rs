//! Draft 5, P6 (build step 3, part C1): the API a Nostracle serves to its peers over Tor, and
//! the pieces its peers need to call it. See `drafts/part-c-design.md`, sections 5 and 6.
//!
//! Every answer is a signed [`Envelope`]: a BIP-340 signature by the Nostracle's key over a
//! tagged hash of the message type, the path, the signer, the time and the payload. A peer
//! checks it with [`open`], so an answer is never trusted for where it came from, only for who
//! signed it.

use crate::blind::ExitRequestLock;
use crate::dispute::DisputeRequest;
use crate::intent::{PeerCalls, PeerCtx};
use crate::price::Fiat;
use crate::storage::{FileStorage, SlotEvidence, StoredRound};
use anyhow::{anyhow, ensure, Context, Result};
use axum::extract::DefaultBodyLimit;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kormir::bitcoin::hashes::{sha256, Hash, HashEngine};
use kormir::bitcoin::secp256k1::schnorr::Signature;
use kormir::bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use nostr_sdk::{Event, EventBuilder, JsonUtil, Keys, Kind, Tag};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// The tag of the hash every envelope signs.
pub const TAG: &str = "p2pfiat/peer-api/v1";
/// Δ: the time a peer call gets, retries included. A signed answer older than this is refused.
pub const DELTA_SECS: u64 = 60;
/// ε: the largest clock difference allowed between honest Nostracles.
pub const CLOCK_SKEW_SECS: u64 = 5;
/// One HTTP attempt to a peer, so a stalled Tor circuit does not use up Δ.
pub const ATTEMPT_SECS: u64 = 15;
/// Requests served at the same time; more get `503`.
pub const MAX_CONCURRENT: usize = 16;
/// The replaceable Nostr event that holds a Nostracle's onion address.
pub const KIND_PEER_ADDRESS: u16 = 30078;
/// Its `d` tag.
pub const PEER_ADDRESS_D: &str = "p2pfiat-peer-api";

/// A signed answer or peer call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// The message type: `info`, `coin` or `slot` (C2 and C3 add their own).
    #[serde(rename = "type")]
    pub kind: String,
    /// The canonical path, for example `/v1/coins/<txid>:<vout>` in lower case.
    pub path: String,
    /// The signer's x-only pubkey, hex.
    pub signer: String,
    /// When it was signed (unix seconds).
    pub served_at: u64,
    /// The payload as a fixed JSON string: a forward can add a signature around it without
    /// serializing it again.
    pub payload_json: String,
    /// BIP-340 signature over [`Envelope::digest`], hex.
    pub sig: String,
}

/// One context for every signature and check (Antigravity's review of PR 42: a new one per
/// request costs CPU under a flood).
static SECP: std::sync::LazyLock<Secp256k1<kormir::bitcoin::secp256k1::All>> =
    std::sync::LazyLock::new(Secp256k1::new);

fn tagged_hash(data: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(TAG.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_ref());
    engine.input(tag.as_ref());
    engine.input(data);
    sha256::Hash::from_engine(engine).to_byte_array()
}

impl Envelope {
    /// What the signature covers.
    pub fn digest(&self) -> [u8; 32] {
        let data = serde_json::to_vec(&(
            &self.kind,
            &self.path,
            &self.signer,
            self.served_at,
            &self.payload_json,
        ))
        .expect("a tuple of strings and a number serializes");
        tagged_hash(&data)
    }

    /// Sign `payload` as `kind` for `path` at `now`.
    pub fn sign(
        secret: &SecretKey,
        kind: &str,
        path: &str,
        payload: &impl Serialize,
        now: u64,
    ) -> Result<Self> {
        let secp = &*SECP;
        let keypair = Keypair::from_secret_key(secp, secret);
        let mut env = Self {
            kind: kind.to_string(),
            path: path.to_string(),
            signer: hex::encode(keypair.x_only_public_key().0.serialize()),
            served_at: now,
            payload_json: serde_json::to_string(payload)?,
            sig: String::new(),
        };
        let msg = Message::from_digest(env.digest());
        env.sig = hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &keypair).serialize());
        Ok(env)
    }

    /// Whether the signature is the signer's.
    fn verify(&self) -> Result<()> {
        let pk =
            XOnlyPublicKey::from_slice(&hex::decode(&self.signer).context("signer is not hex")?)
                .context("signer is not a pubkey")?;
        let sig = Signature::from_slice(&hex::decode(&self.sig).context("sig is not hex")?)
            .context("sig is not a signature")?;
        SECP.verify_schnorr(&sig, &Message::from_digest(self.digest()), &pk)
            .map_err(|_| anyhow!("bad signature"))
    }

    /// The signer (lower case) and payload of a message of this type and path, however old. For
    /// messages that carry their own time binding (a round's `started_at`) or that are kept as a
    /// proof; anything else goes through [`open`].
    pub fn open_any_age<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        path: &str,
    ) -> Result<(String, T)> {
        ensure!(
            self.kind == kind && self.path == path,
            "expected a {kind} message for {path}"
        );
        self.verify()?;
        let payload = serde_json::from_str(&self.payload_json).context("not a valid payload")?;
        Ok((self.signer.to_lowercase(), payload))
    }
}

/// Check `env` and return its payload: the right type and path, the expected signer if one is
/// given, signed at most `DELTA_SECS` ago and not more than `CLOCK_SKEW_SECS` ahead, with a
/// valid signature.
pub fn open(
    env: &Envelope,
    kind: &str,
    path: &str,
    signer: Option<&str>,
    now: u64,
) -> Result<serde_json::Value> {
    ensure!(
        env.kind == kind,
        "expected a {kind} message, got {}",
        env.kind
    );
    ensure!(env.path == path, "expected {path}, got {}", env.path);
    if let Some(s) = signer {
        ensure!(
            env.signer.eq_ignore_ascii_case(s.trim()),
            "signed by {}, not {s}",
            env.signer
        );
    }
    ensure!(
        env.served_at <= now.saturating_add(CLOCK_SKEW_SECS),
        "signed in the future"
    );
    ensure!(
        now <= env.served_at.saturating_add(DELTA_SECS),
        "older than {DELTA_SECS} s"
    );
    env.verify()?;
    serde_json::from_str(&env.payload_json).context("payload is not JSON")
}

/// The canonical path of a coin: `txid:vout` in lower case.
pub fn coin_path(outpoint: &str) -> String {
    format!("/v1/coins/{}", outpoint.trim().to_lowercase())
}

/// The canonical path of a slot.
pub fn slot_path(currency: &str, slot: u64) -> String {
    format!("/v1/slots/{}/{slot}", currency.trim().to_uppercase())
}

/// `GET /v1/info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoView {
    pub pubkey: String,
    pub version: String,
    pub now: u64,
}

/// What a Nostracle's dispute signature for a coin binds, without the signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeLockView {
    pub txid_hex: String,
    pub leaf_hash_hex: String,
}

/// `GET /v1/coins/:outpoint`: what this Nostracle holds for a coin. Unknown coins give empty
/// fields, so an answer never depends on whether the asker named a coin it knows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoinView {
    pub outpoint: String,
    pub exit_lock: Option<ExitRequestLock>,
    pub fences: Vec<u64>,
    pub committed: Vec<u64>,
    pub dispute_lock: Option<DisputeLockView>,
    /// The contract terms both parties signed.
    pub manifest: Option<DisputeRequest>,
    /// Its own signed `kind: 8882` and `kind: 8881` records, per logical key.
    pub records: BTreeMap<String, String>,
    /// The price sets it froze for the slot of its exit lock (P1).
    pub frozen: BTreeMap<String, Vec<crate::blind::SlotAttestationProof>>,
    /// The rounds it decided, with their proof.
    #[serde(default)]
    pub rounds: Vec<StoredRound>,
    /// Per slot, the `Cert_2` and prices behind a commitment, so anyone can finish the slot (P4).
    #[serde(default)]
    pub evidence: BTreeMap<u64, SlotEvidence>,
}

/// `GET /v1/slots/:currency/:slot`: its own announcement and attestation for the slot, and the
/// price sets it froze, even before it holds a lock on any coin.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlotView {
    pub event_id: String,
    /// Its `kind: 88` announcement, as Nostr event JSON.
    pub announcement: Option<String>,
    /// Its `kind: 89` attestation, as Nostr event JSON.
    pub attestation: Option<String>,
    pub frozen: BTreeMap<String, Vec<crate::blind::SlotAttestationProof>>,
}

/// What the server needs: the shared storage and the key it signs with.
#[derive(Clone)]
pub struct ApiState {
    storage: FileStorage,
    secret: SecretKey,
    pubkey_hex: String,
    busy: Arc<Semaphore>,
    /// The rounds, and what it takes to answer in them. `None` without `peer_api.tor_socks`.
    peers: Option<(PeerCtx, PeerCalls)>,
}

impl ApiState {
    pub fn new(storage: FileStorage, secret: SecretKey) -> Self {
        let pubkey_hex = hex::encode(
            Keypair::from_secret_key(&SECP, &secret)
                .x_only_public_key()
                .0
                .serialize(),
        );
        Self {
            storage,
            secret,
            pubkey_hex,
            busy: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            peers: None,
        }
    }

    pub fn with_peers(mut self, ctx: PeerCtx, calls: PeerCalls) -> Self {
        self.peers = Some((ctx, calls));
        self
    }

    fn signed(&self, kind: &str, path: &str, payload: &impl Serialize) -> ApiResult {
        Envelope::sign(&self.secret, kind, path, payload, crate::oracle::now())
            .map(Json)
            .map_err(|e| {
                log::warn!("peer api: {e:#}");
                StatusCode::INTERNAL_SERVER_ERROR
            })
    }
}

type ApiResult = std::result::Result<Json<Envelope>, StatusCode>;

fn fiat_of(code: &str) -> Option<Fiat> {
    match code.trim().to_uppercase().as_str() {
        "USD" => Some(Fiat::Usd),
        "EUR" => Some(Fiat::Eur),
        _ => None,
    }
}

/// Largest request body: a `sign-intent` carries a manifest, a `Cert_2` and attestations.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// The same for a round message: a forward wraps a state message (`round::MAX_STATE_BYTES`), and
/// JSON inside JSON grows.
pub const MAX_ROUND_BODY_BYTES: usize = 1 << 20;
/// Time a request gets, body included, against slow senders.
pub const REQUEST_SECS: u64 = 20;

/// The routes: the `GET` views (C1) and `POST /v1/sign-intent` (C2) and `/v1/round` (C3).
pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/coins/{outpoint}", get(coin))
        .route("/v1/slots/{currency}/{slot}", get(slot))
        .route(crate::intent::SIGN_INTENT_PATH, post(sign_intent))
        .route(
            crate::round::ROUND_PATH,
            post(round).layer(DefaultBodyLimit::max(MAX_ROUND_BODY_BYTES)),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(state.clone(), limit))
        .with_state(state)
}

/// Before any body is read: at most `MAX_CONCURRENT` requests at once (more get `503`), and
/// `REQUEST_SECS` for each, body included, against slow senders.
async fn limit(
    State(st): State<ApiState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Ok(_permit) = st.busy.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    tokio::time::timeout(Duration::from_secs(REQUEST_SECS), next.run(req))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

/// `POST /v1/sign-intent` (B1): a peer tells this Nostracle that it is about to sign a slot.
async fn sign_intent(State(st): State<ApiState>, Json(env): Json<Envelope>) -> ApiResult {
    let now = crate::oracle::now();
    let v = open(
        &env,
        "sign-intent",
        crate::intent::SIGN_INTENT_PATH,
        None,
        now,
    )
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    let intent: crate::intent::SignIntent =
        serde_json::from_value(v).map_err(|_| StatusCode::BAD_REQUEST)?;
    if intent.created_at != env.served_at {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Away before, and not caught up: no answer yet. The sender asks again until Δ passed.
    if let Some((ctx, calls)) = &st.peers {
        // only for the contract this Nostracle locked: any other gets `invalid` below
        let terms = &intent.manifest;
        if crate::intent::knows_contract(&st.storage, terms)
            && !ctx.rounds.is_current(&ctx.me(), terms, now)
        {
            calls.catch_up(ctx, terms, now);
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let rounds = st
        .peers
        .as_ref()
        .map(|(ctx, _)| ctx.rounds.clone())
        .unwrap_or_default();
    let answer =
        crate::intent::answer_intent(&st.storage, &rounds, &intent, &env.signer, &st.pubkey_hex);
    st.signed(
        "sign-intent-answer",
        crate::intent::SIGN_INTENT_PATH,
        &answer,
    )
}

/// `POST /v1/round` (B2): a peer's message in a round. `204`: taken; `400`: of no use here.
async fn round(
    State(st): State<ApiState>,
    Json(env): Json<Envelope>,
) -> std::result::Result<StatusCode, StatusCode> {
    let (ctx, calls) = st.peers.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let no_use = |e: anyhow::Error| {
        log::info!("{} from {}: {e:#}", env.kind, env.signer);
        if e.is::<crate::rounds::NotStored>() {
            return StatusCode::SERVICE_UNAVAILABLE; // send it again
        }
        StatusCode::BAD_REQUEST
    };
    let me = ctx.me();
    if let Some(terms) = ctx.rounds.unknown_coin(&me, &env).map_err(no_use)? {
        // not the coin of these terms, or no server answered: the peer sends it again
        ctx.chain.check_coin(&terms).await.map_err(|e| {
            log::info!("round on an unknown coin: {e:#}");
            StatusCode::SERVICE_UNAVAILABLE
        })?;
    }
    let out = ctx
        .rounds
        .receive(&me, &env, crate::oracle::now())
        .map_err(no_use)?;
    calls.send_rounds(ctx, out);
    Ok(StatusCode::NO_CONTENT)
}

/// Serve the API on `listen` until the process ends.
pub async fn serve(listen: &str, state: ApiState) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("peer api: listen on {listen}"))?;
    log::info!("peer api listening on {listen}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn info(State(st): State<ApiState>) -> ApiResult {
    let view = InfoView {
        pubkey: st.pubkey_hex.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        now: crate::oracle::now(),
    };
    st.signed("info", "/v1/info", &view)
}

async fn coin(State(st): State<ApiState>, Path(outpoint): Path<String>) -> ApiResult {
    let outpoint = outpoint.trim().to_lowercase();
    if !valid_outpoint(&outpoint) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let view = coin_view(&st.storage, &outpoint);
    st.signed("coin", &coin_path(&outpoint), &view)
}

/// What this Nostracle shows of a coin.
pub fn coin_view(s: &FileStorage, outpoint: &str) -> CoinView {
    let outpoint = outpoint.trim().to_lowercase();
    let kept = s.coin_records(&outpoint);
    let exit_lock = s.get_exit_lock(&outpoint);
    let frozen = match (&kept, &exit_lock) {
        (Some(k), Some(l)) => s.frozen_sets_for(&k.manifest.currency, l.target_slot_epoch),
        _ => BTreeMap::new(),
    };
    CoinView {
        outpoint: outpoint.clone(),
        exit_lock,
        fences: s.fences_for(&outpoint),
        committed: s.committed_for(&outpoint),
        dispute_lock: s.get_dispute_lock(&outpoint).map(|d| DisputeLockView {
            txid_hex: d.txid_hex,
            leaf_hash_hex: d.leaf_hash_hex,
        }),
        manifest: kept.as_ref().map(|k| k.manifest.clone()),
        records: kept.map(|k| k.records).unwrap_or_default(),
        frozen,
        rounds: s.rounds_for(&outpoint),
        evidence: s.all_evidence(&outpoint),
    }
}

async fn slot(
    State(st): State<ApiState>,
    Path((currency, slot)): Path<(String, u64)>,
) -> ApiResult {
    let fiat = fiat_of(&currency).ok_or(StatusCode::NOT_FOUND)?;
    let event_id = format!("{}-{slot}", fiat.pair());
    let rec = st.storage.nostr_record(&event_id);
    let view = SlotView {
        event_id,
        announcement: rec.announcement.map(|e| e.as_json()),
        attestation: rec.attestation.map(|e| e.as_json()),
        frozen: st.storage.frozen_sets_for(fiat.code(), slot),
    };
    st.signed("slot", &slot_path(fiat.code(), slot), &view)
}

/// `txid:vout`: 64 hex digits, a colon and a number.
fn valid_outpoint(outpoint: &str) -> bool {
    let Some((txid, vout)) = outpoint.split_once(':') else {
        return false;
    };
    txid.len() == 64
        && txid.chars().all(|c| c.is_ascii_hexdigit())
        && !vout.is_empty()
        && vout.len() <= 10
        && vout.chars().all(|c| c.is_ascii_digit())
}

/// The `kind: 30078` event that publishes this Nostracle's onion address.
pub fn address_event(keys: &Keys, url: &str) -> Result<Event> {
    ensure!(
        valid_onion_url(url),
        "not an http://<v3 onion> address: {url}"
    );
    let content = serde_json::json!({ "url": url.trim() }).to_string();
    Ok(EventBuilder::new(Kind::Custom(KIND_PEER_ADDRESS), content)
        .tag(Tag::identifier(PEER_ADDRESS_D))
        .sign_with_keys(keys)?)
}

/// `http://<56 base32 characters>.onion`, with an optional port and nothing else: no user,
/// path, query or fragment. A malicious peer must not be able to send honest Nostracles to a
/// clearnet host through Tor exits (Antigravity's review of PR 42). Addresses from the config
/// (`peer_api.peers`) are not limited this way.
pub fn valid_onion_url(url: &str) -> bool {
    let Some(rest) = url.trim().strip_prefix("http://") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let Some(label) = host.strip_suffix(".onion") else {
        return false;
    };
    label.len() == 56
        && label
            .chars()
            .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
}

/// A peer's address from `events`: its valid `kind: 30078` event with our `d` tag and the
/// highest `created_at` (the lowest id on a tie, as NIP-01 orders replaceable events). A wrong
/// address costs only liveness: every answer is signed.
pub fn peer_address(events: &[Event], author_hex: &str) -> Option<String> {
    events
        .iter()
        .filter(|e| {
            e.kind == Kind::Custom(KIND_PEER_ADDRESS)
                && e.pubkey.to_hex().eq_ignore_ascii_case(author_hex.trim())
                && e.tags.identifier() == Some(PEER_ADDRESS_D)
                && e.verify().is_ok()
        })
        .max_by(|a, b| a.created_at.cmp(&b.created_at).then(b.id.cmp(&a.id)))
        .and_then(|e| {
            serde_json::from_str::<serde_json::Value>(&e.content)
                .ok()?
                .get("url")?
                .as_str()
                .map(|u| u.trim().to_string())
        })
        .filter(|u| valid_onion_url(u))
}

/// The HTTP client for calls to peers: through Tor's SOCKS proxy only (`socks5h://`, so
/// `.onion` names never reach local DNS). Price feeds, chain and Ark keep their own client.
pub fn tor_client(socks: &str) -> Result<reqwest::Client> {
    ensure!(
        socks.trim().starts_with("socks5h://"),
        "tor_socks must be a socks5h:// URL"
    );
    Ok(reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(socks.trim())?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(ATTEMPT_SECS))
        .user_agent(concat!("nostracle/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(b: u8) -> SecretKey {
        SecretKey::from_slice(&[b; 32]).unwrap()
    }

    #[test]
    fn an_envelope_opens_only_as_signed() {
        let now = 1_800_000_000;
        let env = Envelope::sign(
            &sk(0x21),
            "coin",
            "/v1/coins/ab:0",
            &serde_json::json!({"a": 1}),
            now,
        )
        .unwrap();
        let signer = env.signer.clone();
        assert_eq!(
            open(&env, "coin", "/v1/coins/ab:0", Some(&signer), now + 10).unwrap(),
            serde_json::json!({"a": 1})
        );
        // another type, path or signer
        assert!(open(&env, "slot", "/v1/coins/ab:0", None, now).is_err());
        assert!(open(&env, "coin", "/v1/coins/ab:1", None, now).is_err());
        let other = Envelope::sign(&sk(0x22), "info", "/", &0, now).unwrap();
        assert!(open(&env, "coin", "/v1/coins/ab:0", Some(&other.signer), now).is_err());
        // too old, or from the future
        assert!(open(&env, "coin", "/v1/coins/ab:0", None, now + DELTA_SECS + 1).is_err());
        assert!(open(
            &env,
            "coin",
            "/v1/coins/ab:0",
            None,
            now - CLOCK_SKEW_SECS - 1
        )
        .is_err());
        // any change breaks the signature
        for tamper in [
            |e: &mut Envelope| e.payload_json = "{\"a\":2}".into(),
            |e: &mut Envelope| e.served_at += 1,
            |e: &mut Envelope| e.signer = other_signer(),
        ] {
            let mut bad = env.clone();
            tamper(&mut bad);
            assert!(open(&bad, "coin", "/v1/coins/ab:0", None, now).is_err());
        }
    }

    fn other_signer() -> String {
        Envelope::sign(&sk(0x23), "info", "/", &0, 0)
            .unwrap()
            .signer
    }

    const OLD: &str = "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    const NEW: &str = "http://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion";

    #[test]
    fn the_address_event_is_read_back_latest_first() {
        let keys = Keys::new(nostr_sdk::SecretKey::from_slice(&[0x21; 32]).unwrap());
        let old = EventBuilder::new(
            Kind::Custom(KIND_PEER_ADDRESS),
            format!(r#"{{"url":"{OLD}"}}"#),
        )
        .tag(Tag::identifier(PEER_ADDRESS_D))
        .custom_created_at(nostr_sdk::Timestamp::from(1_000))
        .sign_with_keys(&keys)
        .unwrap();
        let new = address_event(&keys, NEW).unwrap();
        let other_d = EventBuilder::new(
            Kind::Custom(KIND_PEER_ADDRESS),
            format!(r#"{{"url":"{NEW}x"}}"#),
        )
        .tag(Tag::identifier("something-else"))
        .sign_with_keys(&keys)
        .unwrap();
        let author = keys.public_key().to_hex();
        assert_eq!(
            peer_address(&[old.clone(), new, other_d], &author).as_deref(),
            Some(NEW)
        );
        assert_eq!(
            peer_address(std::slice::from_ref(&old), &author).as_deref(),
            Some(OLD)
        );
        assert!(peer_address(&[old], &"00".repeat(32)).is_none());
        assert!(address_event(&keys, "ftp://x.onion").is_err());
        // only a v3 onion, with nothing after its port
        for bad in [
            "http://example.com",
            "https://new.onion",
            "http://abc.onion",
            &format!("{NEW}/path"),
            &format!("{NEW}?q=1"),
            &format!("http://user@{}", &NEW[7..]),
        ] {
            assert!(!valid_onion_url(bad), "{bad}");
        }
        assert!(valid_onion_url(&format!("{NEW}:8080")));
        assert!(valid_onion_url(&format!("{NEW}/")));
        // a clearnet address in a peer's event is ignored
        let clearnet = EventBuilder::new(
            Kind::Custom(KIND_PEER_ADDRESS),
            r#"{"url":"http://example.com"}"#,
        )
        .tag(Tag::identifier(PEER_ADDRESS_D))
        .sign_with_keys(&keys)
        .unwrap();
        assert!(peer_address(&[clearnet], &author).is_none());
    }

    #[test]
    fn peer_calls_go_through_socks5h_only() {
        assert!(tor_client("socks5h://tor:9050").is_ok());
        assert!(tor_client("socks5://tor:9050").is_err());
        assert!(tor_client("http://tor:9050").is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_full_server_sheds_load_before_reading_a_body() {
        let dir = tempfile::tempdir().unwrap();
        let state = ApiState::new(
            FileStorage::open(dir.path().join("db.json")).unwrap(),
            sk(0x21),
        );
        let held = state
            .busy
            .clone()
            .try_acquire_many_owned(MAX_CONCURRENT as u32)
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let http = reqwest::Client::new();
        let status = |res: reqwest::Response| res.status();
        let info = http
            .get(format!("http://{addr}/v1/info"))
            .send()
            .await
            .unwrap();
        assert_eq!(status(info), StatusCode::SERVICE_UNAVAILABLE);
        // A body is refused unread: the server answers, or closes the connection while the
        // client still sends.
        let refused = |res: reqwest::Result<reqwest::Response>, code: StatusCode| match res {
            Ok(r) => assert_eq!(r.status(), code),
            Err(e) => assert!(e.is_request(), "{e}"),
        };
        let post = || {
            http.post(format!("http://{addr}{}", crate::intent::SIGN_INTENT_PATH))
                .header("content-type", "application/json")
                .body(vec![b' '; MAX_BODY_BYTES + 1])
                .send()
        };
        refused(post().await, StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
        refused(post().await, StatusCode::PAYLOAD_TOO_LARGE);
        let info = http
            .get(format!("http://{addr}/v1/info"))
            .send()
            .await
            .unwrap();
        assert_eq!(status(info), StatusCode::OK);
    }

    const TXID: &str = "abababababababababababababababababababababababababababababababab";

    #[tokio::test(flavor = "current_thread")]
    async fn the_server_answers_signed_views() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::open(dir.path().join("db.json")).unwrap();
        storage
            .fence_slot(&format!("{}:0", TXID.to_uppercase()), 1_200)
            .unwrap();
        storage.commit_slot(&format!("{TXID}:0"), 600, "").unwrap();
        let state = ApiState::new(storage, sk(0x21));
        let me = state.pubkey_hex.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let http = reqwest::Client::new();
        let get_url = |path: &str| {
            let http = http.clone();
            let url = format!("http://{addr}{path}");
            async move { http.get(url).send().await.unwrap() }
        };
        let get = |path: &'static str| get_url(path);
        let now = crate::oracle::now();

        let info: Envelope = get("/v1/info").await.json().await.unwrap();
        let v = open(&info, "info", "/v1/info", Some(&me), now).unwrap();
        assert_eq!(v["pubkey"], me);

        // `:` and `%3A`, any case: one canonical coin
        let colon = format!("/v1/coins/{TXID}:0");
        let encoded = format!("/v1/coins/{}%3A0", TXID.to_uppercase());
        for path in [colon, encoded] {
            let env: Envelope = get_url(&path).await.json().await.unwrap();
            let v = open(
                &env,
                "coin",
                &coin_path(&format!("{TXID}:0")),
                Some(&me),
                now,
            )
            .unwrap();
            let view: CoinView = serde_json::from_value(v).unwrap();
            assert_eq!(view.fences, vec![1_200]);
            assert_eq!(view.committed, vec![600]);
            assert!(view.exit_lock.is_none());
        }

        let env: Envelope = get("/v1/slots/usd/1800000000").await.json().await.unwrap();
        let view: SlotView = serde_json::from_value(
            open(
                &env,
                "slot",
                &slot_path("USD", 1_800_000_000),
                Some(&me),
                now,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(view.event_id, "btcusd-1800000000");
        assert!(view.announcement.is_none());
        assert_eq!(get("/v1/slots/gbp/1").await.status(), StatusCode::NOT_FOUND);
        // not an outpoint
        assert_eq!(
            get("/v1/coins/ab:0").await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get("/v1/coins/..%2Fx").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
}
