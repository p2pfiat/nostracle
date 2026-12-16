use nostracle::config::Config;
use std::collections::HashSet;

/// Relays the p2pFiat web app reads (`DEFAULT_RELAYS` in its `offerbook.js`), without
/// relay.noswhere.com: a search relay that serves no events to a plain REQ.
const APP_RELAYS: &[&str] = &[
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://relay.satlantis.io",
    "wss://relay.nostr.net",
];

fn example() -> Config {
    let cfg: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
    cfg.check().unwrap();
    cfg
}

#[test]
fn example_relays_overlap_with_the_web_app() {
    let cfg = example();
    for r in APP_RELAYS {
        assert!(
            cfg.relays.iter().any(|c| c == r),
            "{r} missing from config.example.toml"
        );
    }
}

#[test]
fn example_relays_are_unique() {
    let cfg = example();
    assert_eq!(
        cfg.relays.iter().collect::<HashSet<_>>().len(),
        cfg.relays.len()
    );
}

#[test]
fn min_sources_is_checked_per_currency() {
    use nostracle::price::Fiat;
    let mut cfg = example();
    let ok = |cfg: &Config| cfg.check().is_ok();

    // only the exchange sources: five for USD (with DIA), four for EUR
    cfg.nostr_feeds.enabled = false;
    cfg.min_sources = 5;
    cfg.pairs = vec![Fiat::Usd];
    assert!(ok(&cfg), "USD has five sources");
    cfg.pairs = vec![Fiat::Usd, Fiat::Eur];
    let err = cfg.check().unwrap_err().to_string();
    assert!(err.contains("4 available EUR feeds"), "{err}");
    cfg.min_sources = 4;
    assert!(ok(&cfg));

    // the nostr feeds serve both currencies
    cfg.nostr_feeds.enabled = true;
    cfg.nostr_feeds.orderbook_enabled = false;
    cfg.min_sources = 6;
    assert!(ok(&cfg));
    cfg.min_sources = 7;
    assert!(!ok(&cfg), "seven USD feeds, but only six for EUR");
    cfg.nostr_feeds.orderbook_enabled = true;
    assert!(ok(&cfg));
}

#[test]
fn explicit_series_still_get_the_blind_slot_series() {
    // The example config lists only hourly and daily series, like the live configs.
    let mut cfg = example();
    assert!(!cfg.series.iter().any(|s| s.interval_secs == 600));
    cfg.add_blind_slots();
    assert_eq!(
        cfg.series
            .iter()
            .filter(|s| s.interval_secs == nostracle::config::BLIND_SLOT_SECS)
            .count(),
        1
    );
    cfg.add_blind_slots();
    assert_eq!(
        cfg.series.iter().filter(|s| s.interval_secs == 600).count(),
        1
    );
    cfg.check().unwrap();
}

#[test]
fn the_peer_api_is_off_unless_configured() {
    assert!(example().peer_api.listen.is_none());
    let on = format!(
        "{}\n[peer_api]\nlisten = \"0.0.0.0:8790\"\nonion_address = \"http://x.onion\"\ntor_socks = \"socks5h://172.30.90.10:9050\"\n",
        include_str!("../config.example.toml")
    );
    let cfg: Config = toml::from_str(&on).unwrap();
    assert_eq!(cfg.peer_api.listen.as_deref(), Some("0.0.0.0:8790"));
    assert_eq!(
        cfg.peer_api.tor_socks.as_deref(),
        Some("socks5h://172.30.90.10:9050")
    );
    let typo = format!(
        "{}\n[peer_api]\nlisen = \"x\"\n",
        include_str!("../config.example.toml")
    );
    assert!(toml::from_str::<Config>(&typo).is_err());
}
