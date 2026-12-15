//! Counting the prices of a slot on a local relay (draft 5, P5): spam and a peer's own
//! announcements cannot push a price out, and dead relays never prove a price is missing.
use kormir::bitcoin::secp256k1::SecretKey;
use kormir::Oracle;
use nostr_relay_builder::MockRelay;
use nostr_sdk::prelude::*;
use nostracle::nip88::{
    announcement_event, attestation_event, KIND_ANNOUNCEMENT, KIND_ATTESTATION,
};
use nostracle::oracle::{event_id, fetch_slot_attestations, now};
use nostracle::price::Fiat;
use nostracle::storage::FileStorage;
use std::collections::HashSet;
use std::time::Duration;

fn sk(b: u8) -> SecretKey {
    SecretKey::from_slice(&[b; 32]).unwrap()
}

fn keys(b: u8) -> Keys {
    Keys::parse(&hex::encode(sk(b).secret_bytes())).unwrap()
}

/// The kind-88 and kind-89 events of oracle `b` for BTC/USD at `slot`.
async fn slot_events(b: u8, slot: u64, price: i64) -> (Event, Event) {
    let dir = tempfile::tempdir().unwrap();
    let storage = FileStorage::open(dir.path().join("events.json")).unwrap();
    let oracle = Oracle::from_signing_key(storage, sk(b)).unwrap();
    let ev_id = event_id(Fiat::Usd, slot);
    let ann = oracle
        .create_numeric_event(ev_id.clone(), 20, false, 0, "USD".into(), slot as u32)
        .await
        .unwrap();
    let att = oracle.sign_numeric_event(ev_id, price).await.unwrap();
    let ann_ev = announcement_event(&keys(b), &ann, &[], None).unwrap();
    let att_ev = attestation_event(&keys(b), &att, "USD", ann_ev.id).unwrap();
    (ann_ev, att_ev)
}

#[tokio::test(flavor = "current_thread")]
async fn slot_prices_survive_spam_and_dead_relays_prove_nothing() {
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await.to_string();
    let client = Client::default();
    client.add_relay(url.as_str()).await.unwrap();
    client.connect().await;
    client.wait_for_connection(Duration::from_secs(5)).await;

    // a slot that matured a little before the attestations are made
    let slot = (now() / 600) * 600;
    let (ann_a, att_a) = slot_events(0x21, slot, 60_000).await;
    let (ann_b, att_b) = slot_events(0x22, slot, 60_100).await;
    for ev in [&ann_a, &att_a, &ann_b, &att_b] {
        client.send_event(ev).await.unwrap();
    }

    // Spam: 60 kind-89 events of another author that point at the peers' announcements, and
    // 105 newer kind-88 events of peer A itself.
    let spammer = Keys::generate();
    for i in 0..60 {
        let ann = if i % 2 == 0 { ann_a.id } else { ann_b.id };
        let ev = EventBuilder::new(Kind::Custom(KIND_ATTESTATION), format!("junk {i}"))
            .tag(Tag::event(ann))
            .sign_with_keys(&spammer)
            .unwrap();
        client.send_event(&ev).await.unwrap();
    }
    for i in 0..105 {
        let ev = EventBuilder::new(Kind::Custom(KIND_ANNOUNCEMENT), format!("later {i}"))
            .custom_created_at(Timestamp::from(now() + 1 + i))
            .sign_with_keys(&keys(0x21))
            .unwrap();
        client.send_event(&ev).await.unwrap();
    }

    let pk = |b: u8| keys(b).public_key().to_hex();
    let quorum: HashSet<String> = [pk(0x21), pk(0x22), pk(0x23)].into_iter().collect();
    let found = fetch_slot_attestations(&client, "USD", slot, &quorum, &HashSet::new(), 3_600, 1)
        .await
        .expect("the relay is connected");
    let priced: HashSet<String> = found.into_iter().map(|(opk, _)| opk).collect();
    assert_eq!(priced, [pk(0x21), pk(0x22)].into_iter().collect());

    // An oracle in `skip` is not fetched again.
    let skip: HashSet<String> = [pk(0x21)].into_iter().collect();
    let found = fetch_slot_attestations(&client, "USD", slot, &quorum, &skip, 3_600, 1)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);

    // With one relay configured, a minimum of 2 asks for that one relay only.
    let found = fetch_slot_attestations(&client, "USD", slot, &quorum, &HashSet::new(), 3_600, 2)
        .await
        .expect("all configured relays are connected");
    assert_eq!(found.len(), 2);

    // Too few connected relays: unknown, never "no price".
    client.add_relay("ws://127.0.0.1:1").await.unwrap();
    client.connect().await;
    assert!(
        fetch_slot_attestations(&client, "USD", slot, &quorum, &HashSet::new(), 3_600, 2)
            .await
            .is_none()
    );
    let dead = Client::default();
    dead.add_relay("ws://127.0.0.1:1").await.unwrap();
    dead.connect().await;
    assert!(
        fetch_slot_attestations(&dead, "USD", slot, &quorum, &HashSet::new(), 3_600, 1)
            .await
            .is_none()
    );
}
