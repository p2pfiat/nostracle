use kormir::bitcoin::secp256k1::SecretKey;
use kormir::storage::Storage;
use kormir::Oracle;
use nostracle::storage::FileStorage;

fn key() -> SecretKey {
    SecretKey::from_slice(&[7u8; 32]).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn announce_attest_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");

    {
        let oracle = Oracle::from_signing_key(FileStorage::open(&db).unwrap(), key()).unwrap();
        let ann = oracle
            .create_numeric_event("btcusd-1000".into(), 20, false, 0, "USD".into(), 1000)
            .await
            .unwrap();
        assert_eq!(ann.oracle_event.oracle_nonces.len(), 20);
        ann.validate(&kormir::bitcoin::secp256k1::Secp256k1::new()).unwrap();

        let att = oracle.sign_numeric_event("btcusd-1000".into(), 97_123).await.unwrap();
        assert_eq!(att.signatures.len(), 20);
        // Each signature commits to the announced nonce (R = first 32 bytes).
        for (sig, nonce) in att.signatures.iter().zip(&ann.oracle_event.oracle_nonces) {
            assert_eq!(&sig.as_ref()[..32], &nonce.serialize()[..]);
        }
        // binary digits of 97123, most significant first
        let bits: String = att.outcomes.concat();
        assert_eq!(u64::from_str_radix(&bits, 2).unwrap(), 97_123);
    }

    // Reopen from disk: state is persisted.
    let storage = FileStorage::open(&db).unwrap();
    let next = storage.get_next_nonce_indexes(1).await.unwrap();
    assert_eq!(next, vec![20], "nonce counter must survive restart");

    let oracle = Oracle::from_signing_key(storage, key()).unwrap();
    let err = oracle.sign_numeric_event("btcusd-1000".into(), 1).await.unwrap_err();
    assert!(matches!(err, kormir::error::Error::EventAlreadySigned));

    // Re-announcing the same event id is refused (would burn fresh nonces under an existing id).
    assert!(oracle
        .create_numeric_event("btcusd-1000".into(), 20, false, 0, "USD".into(), 1000)
        .await
        .is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn archive_and_bump() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");
    let oracle = Oracle::from_signing_key(FileStorage::create(&db).unwrap(), key()).unwrap();
    for m in [1000u32, 5000] {
        oracle
            .create_numeric_event(format!("btcusd-{m}"), 4, false, 0, "USD".into(), m)
            .await
            .unwrap();
    }
    oracle.storage.mark_missed("btcusd-1000").unwrap();
    assert_eq!(oracle.storage.archive_before(2000).unwrap(), 1);
    assert_eq!(oracle.storage.list_events().len(), 1);
    assert!(oracle.storage.missed().is_empty());
    let archived = std::fs::read_to_string(oracle.storage.archive_path()).unwrap();
    assert!(archived.contains("btcusd-1000") && archived.contains("\"missed\":true"));

    // archiving never rewinds the nonce counter
    assert_eq!(oracle.storage.next_nonce_index(), 8);
    assert_eq!(oracle.storage.bump_nonces(1000).unwrap(), 1008);
    drop(oracle);
    assert_eq!(FileStorage::open(&db).unwrap().next_nonce_index(), 1008);
    assert!(FileStorage::create(&db).is_err(), "create must not overwrite");
}

#[tokio::test(flavor = "current_thread")]
async fn batched_writes_reach_disk_on_save() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");
    let st = FileStorage::create(&db).unwrap();

    // relay acks stay in memory until `save`
    st.update_nostr_unsaved("btcusd-1000", |r| r.announcement_acks = 3);
    assert_eq!(st.nostr_record("btcusd-1000").announcement_acks, 3);
    assert_eq!(
        FileStorage::open(&db).unwrap().nostr_record("btcusd-1000").announcement_acks,
        0
    );
    st.save().unwrap();
    assert_eq!(
        FileStorage::open(&db).unwrap().nostr_record("btcusd-1000").announcement_acks,
        3
    );

    // many missed events, one write
    let ids: Vec<String> = (1..=3).map(|i| format!("btcusd-{i}")).collect();
    st.mark_missed_all(&ids).unwrap();
    st.mark_missed_all(&[]).unwrap();
    let back = FileStorage::open(&db).unwrap();
    assert!(ids.iter().all(|id| back.is_missed(id)));
}

/// The state as `export` writes it.
fn dump(st: &FileStorage, dir: &std::path::Path) -> serde_json::Value {
    let out = dir.join(format!("dump-{}.json", rand::random::<u64>()));
    st.export(&out).unwrap();
    serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap()
}

/// A database from before the journal is taken over, and what is saved in small pieces after that
/// is the same state that is in memory.
#[tokio::test(flavor = "current_thread")]
async fn an_old_database_goes_on_with_a_journal() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");
    let journal = dir.path().join("events.journal");
    let first = Oracle::from_signing_key(FileStorage::create(dir.path().join("first.json")).unwrap(), key()).unwrap();
    first.create_numeric_event("btcusd-1000".into(), 20, false, 0, "USD".into(), 1000).await.unwrap();
    first.storage.export(&db).unwrap();
    assert!(first.storage.export(&db).is_err(), "never over an existing file");

    let old = FileStorage::open(&db).unwrap();
    assert_eq!(dump(&old, dir.path()), dump(&first.storage, dir.path()));
    assert!(!journal.exists(), "reading writes nothing");
    let oracle = Oracle::from_signing_key(old, key()).unwrap();
    oracle.sign_numeric_event("btcusd-1000".into(), 97_123).await.unwrap();
    let whole = std::fs::read(&db).unwrap();
    for m in 2..30u32 {
        let id = format!("btcusd-{m}000");
        oracle.create_numeric_event(id.clone(), 20, false, 0, "USD".into(), m * 1000).await.unwrap();
        if m % 3 != 0 {
            oracle.sign_numeric_event(id.clone(), 90_000 + m as i64).await.unwrap();
        }
        oracle.storage.update_nostr(&id, |r| r.announcement_accepted = vec!["wss://a".into()]).unwrap();
        oracle.storage.mark_missed(&format!("btceur-{m}")).unwrap();
    }
    assert_eq!(oracle.storage.archive_before(5000).unwrap(), 4);
    assert_eq!(std::fs::read(&db).unwrap(), whole, "only the journal grew");
    assert_eq!(oracle.storage.next_nonce_index(), 29 * 20);

    let back = FileStorage::open(&db).unwrap();
    assert_eq!(dump(&back, dir.path()), dump(&oracle.storage, dir.path()));
    let back = Oracle::from_signing_key(back, key()).unwrap();
    let again = back.sign_numeric_event("btcusd-7000".into(), 1).await.unwrap_err();
    assert!(matches!(again, kormir::error::Error::EventAlreadySigned));
}

/// Versions before the journal must not start on a file that lacks the latest changes: they need
/// `next_nonce_index` and `events` at the top, and stop without them.
#[test]
fn versions_before_the_journal_stop_at_the_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");
    let st = FileStorage::create(&db).unwrap();
    let new: serde_json::Value = serde_json::from_slice(&std::fs::read(&db).unwrap()).unwrap();
    assert!(new.get("next_nonce_index").is_none() && new.get("events").is_none());
    let plain = dump(&st, dir.path());
    assert!(plain.get("next_nonce_index").is_some() && plain.get("events").is_some());
}

/// A restored backup starts only after its nonces were skipped ahead.
#[test]
fn a_restored_backup_needs_new_nonces_first() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("events.json");
    let backup = {
        let st = FileStorage::create(&db).unwrap();
        st.bump_nonces(40).unwrap();
        std::fs::read(&db).unwrap()
    };
    let st = FileStorage::open(&db).unwrap();
    st.bump_nonces(40).unwrap(); // a new process writes a new file and journal
    st.bump_nonces(40).unwrap();
    std::fs::write(&db, backup).unwrap();
    assert!(FileStorage::open(&db).is_err(), "the journal is newer than the file");
    std::fs::remove_file(dir.path().join("events.journal")).unwrap();
    assert!(FileStorage::open(&db).is_err(), "the journal is gone");
    assert_eq!(FileStorage::open_restored(&db).unwrap().bump_nonces(1000).unwrap(), 1000);
    assert_eq!(FileStorage::open(&db).unwrap().next_nonce_index(), 1000);
    assert!(FileStorage::create(dir.path().join("events.json")).is_err());
}
