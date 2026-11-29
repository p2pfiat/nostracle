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
