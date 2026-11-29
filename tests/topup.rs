//! Relay top-up end to end against a local relay. No public relays.
use nostr_relay_builder::MockRelay;
use nostr_sdk::prelude::*;
use nostracle::config::Config;
use nostracle::oracle::Service;
use std::time::Duration;

#[tokio::test]
async fn dead_configured_relay_is_topped_up_and_backfilled() {
    let dir = tempfile::tempdir().unwrap();
    let (key, db) = (
        dir.path().join("oracle.key"),
        dir.path().join("events.json"),
    );
    std::fs::write(&key, "07".repeat(32)).unwrap();
    std::fs::write(&db, r#"{"next_nonce_index":0,"events":{}}"#).unwrap();
    let backup = MockRelay::run().await.unwrap();
    let url = backup.url().await.to_string();
    let cfg: Config = toml::from_str(&format!(
        r#"key_file = {key:?}
        db_file = {db:?}
        relays = ["ws://127.0.0.1:1"]
        backup_relays = ["{url}"]
        min_relay_acks = 1
        min_working_relays = 1
        pairs = ["USD"]
        min_sources = 4
        nostr_feeds = {{ enabled = false }}
        [[series]]
        interval_secs = 3600
        horizon_secs = 14400"#
    ))
    .unwrap();
    cfg.check().unwrap();
    let svc = Service::new(cfg, true).await.unwrap();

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
        assert!(rec.announcement_relays.contains(&url));
    }
}
