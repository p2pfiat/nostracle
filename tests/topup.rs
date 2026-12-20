//! Relay top-up end to end against a local relay. No public relays.
use nostr_relay_builder::MockRelay;
use nostr_sdk::prelude::*;
use nostracle::config::Config;
use nostracle::oracle::Service;
use nostracle::storage::NostrRecord;
use std::time::Duration;

fn config(dir: &tempfile::TempDir, relays: &[&str], backup: &str, min_working: usize) -> Config {
    let (key, db) = (
        dir.path().join("oracle.key"),
        dir.path().join("events.json"),
    );
    if !db.exists() {
        std::fs::write(&key, "07".repeat(32)).unwrap();
        std::fs::write(&db, r#"{"next_nonce_index":0,"events":{}}"#).unwrap();
    }
    let cfg: Config = toml::from_str(&format!(
        r#"key_file = {key:?}
        db_file = {db:?}
        relays = {relays:?}
        backup_relays = ["{backup}"]
        min_relay_acks = 1
        min_working_relays = {min_working}
        pairs = ["USD"]
        min_sources = 4
        nostr_feeds = {{ enabled = false }}
        [[series]]
        interval_secs = 3600
        horizon_secs = 14400"#
    ))
    .unwrap();
    cfg.check().unwrap();
    cfg
}

fn accepted_by(rec: &NostrRecord, url: &str) -> bool {
    let url = RelayUrl::parse(url).unwrap();
    rec.announcement_accepted
        .iter()
        .any(|r| RelayUrl::parse(r).unwrap() == url)
}

fn records(svc: &Service) -> Vec<NostrRecord> {
    let st = &svc.oracle.storage;
    st.list_events()
        .iter()
        .map(|e| st.nostr_record(&e.event_id))
        .collect()
}

#[tokio::test]
async fn dead_configured_relay_is_topped_up_and_backfilled() {
    let dir = tempfile::tempdir().unwrap();
    let backup = MockRelay::run().await.unwrap();
    let url = backup.url().await.to_string();
    let svc = Service::new(config(&dir, &["ws://127.0.0.1:1"], &url, 1), true)
        .await
        .unwrap();

    svc.tick().await.unwrap(); // every send fails
    svc.tick().await.unwrap(); // the backup is added and gets everything

    let reader = Client::default();
    reader.add_relay(url.as_str()).await.unwrap();
    reader.connect().await;
    let author = svc.oracle.nostr_keys().public_key();
    let timeout = Duration::from_secs(5);
    let anns = reader
        .fetch_events(Filter::new().author(author).kind(Kind::Custom(88)), timeout)
        .await
        .unwrap();
    assert_eq!(anns.len(), 4);
    let lists = reader
        .fetch_events(Filter::new().author(author).kind(Kind::RelayList), timeout)
        .await
        .unwrap();
    let list = lists.first().expect("relay list published");
    let host = url.trim_end_matches('/');
    assert!(list
        .tags
        .iter()
        .any(|t| t.content().is_some_and(|c| c.contains(host))));
    for e in svc.oracle.storage.list_events() {
        let rec = svc.oracle.storage.nostr_record(&e.event_id);
        assert_eq!(rec.announcement_acks, 1);
        assert!(accepted_by(&rec, &url));
    }
}

#[tokio::test]
async fn added_relay_is_caught_up_without_resending_to_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (
        MockRelay::run().await.unwrap(),
        MockRelay::run().await.unwrap(),
    );
    let (url1, url2) = (
        first.url().await.to_string(),
        second.url().await.to_string(),
    );

    let svc = Service::new(config(&dir, &[&url1], &url1, 0), true)
        .await
        .unwrap();
    svc.tick().await.unwrap();
    let before: Vec<_> = records(&svc);
    assert_eq!(before.len(), 4);
    assert!(before
        .iter()
        .all(|r| accepted_by(r, &url1) && !accepted_by(r, &url2)));

    // Restart with a second relay: only the catch-up runs, no full broadcast, and only a
    // few events per tick.
    let svc = Service::new(config(&dir, &[&url1, &url2], &url1, 0), true)
        .await
        .unwrap();
    svc.tick().await.unwrap();
    let caught_up = records(&svc)
        .iter()
        .filter(|r| accepted_by(r, &url2))
        .count();
    assert_eq!(caught_up, nostracle::relays::BACKFILL_PER_TICK);
    svc.tick().await.unwrap();
    let after = records(&svc);
    assert!(after
        .iter()
        .all(|r| accepted_by(r, &url1) && accepted_by(r, &url2)));
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(
            b.last_broadcast, a.last_broadcast,
            "no broadcast to all relays"
        );
    }

    let reader = Client::default();
    reader.add_relay(url2.as_str()).await.unwrap();
    reader.connect().await;
    let filter = Filter::new()
        .author(svc.oracle.nostr_keys().public_key())
        .kind(Kind::Custom(88));
    let got = reader
        .fetch_events(filter, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(got.len(), 4);
}
