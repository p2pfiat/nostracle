//! End-to-end test for persistent incoming dispute subscriptions on a local MockRelay.
use nostr_relay_builder::MockRelay;
use nostr_sdk::prelude::*;
use nostracle::config::Config;
use nostracle::oracle::Service;
use std::time::Duration;

fn test_config(dir: &tempfile::TempDir, relay: &str) -> Config {
    let (key, db) = (
        dir.path().join("oracle.key"),
        dir.path().join("events.json"),
    );
    std::fs::write(&key, "07".repeat(32)).unwrap();
    std::fs::write(&db, r#"{"next_nonce_index":0,"events":{}}"#).unwrap();
    let cfg: Config = toml::from_str(&format!(
        r#"key_file = {key:?}
        db_file = {db:?}
        relays = ["{relay}"]
        min_relay_acks = 1
        min_working_relays = 0
        pairs = ["USD"]
        chain_urls = []
        ark_urls = []
        nostr_feeds = {{ enabled = false }}
        [[series]]
        interval_secs = 3600
        horizon_secs = 7200"#
    ))
    .unwrap();
    cfg.check().unwrap();
    cfg
}

/// A `sign_dispute` request for an unsupported currency: the oracle answers it with a refusal
/// without touching the chain or price feeds.
fn dispute_request(req_id: &str) -> serde_json::Value {
    let mut req = serde_json::json!({
        "type": "p2pfiat-rpc-req",
        "reqId": "",
        "method": "sign_dispute",
        "params": {
            "contract_id": "sub-contract-1",
            "vtxo_outpoint": "00".repeat(32) + ":0",
            "currency": "XYZ",
            "total_collateral_sats": 100000,
            "notional_fiat": 10.0,
            "opened_at": 1700000000,
            "funding_rate_bps_per_day": 0.0,
            "bounty_sats": 5000,
            "fee_paid_sats": 100,
            "raw_tx_hex": "02000000000000000000",
            "user_pubkey_hex": "02".repeat(32),
            "lp_pubkey_hex": "03".repeat(32),
            "vtxo_pk_script_hex": "5120".to_string() + &"11".repeat(32),
            "dispute_script_hex": "51",
            "user_payout_script_hex": "5120".to_string() + &"22".repeat(32),
            "lp_payout_script_hex": "5120".to_string() + &"33".repeat(32),
            "user_manifest_sig_hex": "00".repeat(64),
            "lp_manifest_sig_hex": "00".repeat(64),
            "leaf_index": 0,
            "dispute_timestamp": 1700000100,
            "dispute_tx_version": 2,
            "dispute_tx_locktime": 0,
            "dispute_tx_input_sequence": 0xfffffffd_u32
        }
    });
    req["reqId"] = serde_json::Value::from(req_id);
    req
}

/// Whether `caller` has received the oracle's refusal for `req_id`.
async fn has_refusal(caller: &Client, caller_pk: PublicKey, req_id: &str) -> bool {
    let replies = caller
        .fetch_events(
            Filter::new().kind(Kind::GiftWrap).pubkey(caller_pk),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    for ev in replies.iter() {
        if let Ok(gift) = caller.unwrap_gift_wrap(ev).await {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&gift.rumor.content) {
                if val.get("reqId").and_then(|v| v.as_str()) == Some(req_id) {
                    assert_eq!(val.get("ok").and_then(|v| v.as_bool()), Some(false));
                    assert_eq!(
                        val.get("error").and_then(|v| v.as_str()),
                        Some("unsupported currency XYZ")
                    );
                    return true;
                }
            }
        }
    }
    false
}

#[tokio::test]
async fn persistent_subscription_receives_and_replies_to_dispute_rpc() {
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await.to_string();
    let svc = Service::new(test_config(&dir, &url), true).await.unwrap();

    svc.tick_scheduled().await.unwrap();

    let mut rx = svc
        .subscribe_incoming()
        .await
        .unwrap()
        .expect("nostr client present");

    let caller_keys = Keys::generate();
    let caller = Client::new(caller_keys.clone());
    caller.add_relay(url.as_str()).await.unwrap();
    caller.connect().await;
    caller.wait_for_connection(Duration::from_secs(5)).await;

    let oracle_pk = svc.oracle.nostr_keys().public_key();
    let req = dispute_request("sub-test-1");
    caller
        .send_private_msg(oracle_pk, req.to_string(), [])
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let note = rx.recv().await.unwrap();
            svc.handle_notification(note).await.unwrap();
            if has_refusal(&caller, caller_keys.public_key(), "sub-test-1").await {
                return;
            }
        }
    })
    .await
    .expect("timed out waiting for subscription-driven dispute reply");
}

#[tokio::test]
async fn fallback_scan_answers_a_request_the_subscription_missed() {
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await.to_string();
    let svc = Service::new(test_config(&dir, &url), true).await.unwrap();

    let caller_keys = Keys::generate();
    let caller = Client::new(caller_keys.clone());
    caller.add_relay(url.as_str()).await.unwrap();
    caller.connect().await;
    caller.wait_for_connection(Duration::from_secs(5)).await;

    // No subscription is open, as when a relay dropped it: only the fallback scan can see this.
    let oracle_pk = svc.oracle.nostr_keys().public_key();
    caller
        .send_private_msg(oracle_pk, dispute_request("fallback-1").to_string(), [])
        .await
        .unwrap();
    assert!(!has_refusal(&caller, caller_keys.public_key(), "fallback-1").await);

    svc.scan_incoming().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !has_refusal(&caller, caller_keys.public_key(), "fallback-1").await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("fallback scan did not answer the request");
}
