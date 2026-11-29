//! Spot price collection from exchanges and robust aggregation of all quotes.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::time::Duration;

/// A fiat currency nostracle can attest BTC prices in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Fiat {
    Usd,
    Eur,
}

impl Fiat {
    pub fn code(self) -> &'static str {
        match self {
            Fiat::Usd => "USD",
            Fiat::Eur => "EUR",
        }
    }

    /// Lowercase pair name used in event ids, e.g. `btcusd`.
    pub fn pair(self) -> String {
        format!("btc{}", self.code().to_lowercase())
    }

    /// Lowercase inverse pair name for social feed tags, e.g. `usdbtc`.
    pub fn inverse_pair(self) -> String {
        format!("{}btc", self.code().to_lowercase())
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code.to_ascii_uppercase().as_str() {
            "USD" => Some(Fiat::Usd),
            "EUR" => Some(Fiat::Eur),
            _ => None,
        }
    }
}

/// Exchanges with public, unauthenticated ticker endpoints.
/// `Dia` is USD-only (DIA has no public BTC/EUR feed) and is skipped for EUR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Kraken,
    Bitstamp,
    Coinbase,
    Bitfinex,
    Dia,
}

pub const ALL_SOURCES: [Source; 5] = [
    Source::Kraken,
    Source::Bitstamp,
    Source::Coinbase,
    Source::Bitfinex,
    Source::Dia,
];

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Kraken => "kraken",
            Source::Bitstamp => "bitstamp",
            Source::Coinbase => "coinbase",
            Source::Bitfinex => "bitfinex",
            Source::Dia => "dia",
        }
    }

    /// DIA quotes BTC in USD only; it never serves EUR, so callers skip it there.
    pub fn supports(self, fiat: Fiat) -> bool {
        !matches!(self, Source::Dia) || matches!(fiat, Fiat::Usd)
    }

    /// Whether the source lists a direct EUR/USD fiat pair. DIA has no fiat FX feed;
    /// Bitfinex has no tEURUSD pair (API answers "symbol: invalid"), so both are out.
    pub fn supports_fx(self) -> bool {
        matches!(self, Source::Kraken | Source::Bitstamp | Source::Coinbase)
    }

    /// Direct EUR/USD ticker URL, if the source has one.
    fn fx_url(self) -> Option<String> {
        match self {
            Source::Kraken => Some("https://api.kraken.com/0/public/Ticker?pair=ZEURZUSD".into()),
            Source::Bitstamp => Some("https://www.bitstamp.net/api/v2/ticker/eurusd/".into()),
            Source::Coinbase => Some("https://api.coinbase.com/v2/prices/EUR-USD/spot".into()),
            Source::Bitfinex | Source::Dia => None,
        }
    }

    fn url(self, fiat: Fiat) -> String {
        let c = fiat.code();
        match self {
            Source::Kraken => format!("https://api.kraken.com/0/public/Ticker?pair=XBT{c}"),
            Source::Bitstamp => {
                format!("https://www.bitstamp.net/api/v2/ticker/btc{}/", c.to_lowercase())
            }
            Source::Coinbase => format!("https://api.coinbase.com/v2/prices/BTC-{c}/spot"),
            Source::Bitfinex => format!("https://api-pub.bitfinex.com/v2/ticker/tBTC{c}"),
            Source::Dia => "https://api.diadata.org/v1/assetQuotation/Bitcoin/0x0000000000000000000000000000000000000000".to_string(),
        }
    }

    /// Extract the last trade price from the exchange's JSON response.
    pub fn parse(self, v: &Value) -> Result<f64> {
        let num = |x: &Value| -> Result<f64> {
            match x {
                Value::String(s) => s.parse::<f64>().context("not a number"),
                Value::Number(n) => n.as_f64().ok_or_else(|| anyhow!("not a number")),
                _ => bail!("unexpected price type"),
            }
        };
        let price = match self {
            Source::Kraken => {
                if let Some(errs) = v["error"].as_array() {
                    if !errs.is_empty() {
                        bail!("kraken error: {errs:?}");
                    }
                }
                let result = v["result"].as_object().ok_or_else(|| anyhow!("no result"))?;
                let (_, t) = result.iter().next().ok_or_else(|| anyhow!("empty result"))?;
                num(&t["c"][0])?
            }
            Source::Bitstamp => num(&v["last"])?,
            Source::Coinbase => num(&v["data"]["amount"])?,
            // [BID, BID_SIZE, ASK, ASK_SIZE, DAILY_CHANGE, DAILY_CHANGE_REL, LAST_PRICE, ...]
            Source::Bitfinex => num(&v[6])?,
            // {"Symbol": "BTC", "Price": 97000.5, "Time": ..., "Signature": ...}
            Source::Dia => num(&v["Price"])?,
        };
        if !(price.is_finite() && price > 0.0) {
            bail!("non-positive price {price}");
        }
        Ok(price)
    }
}

#[derive(Debug, Clone)]
pub struct Quote {
    pub source: &'static str,
    pub price: f64,
}

/// Fetch one source's quote. Failures are logged and skipped.
async fn fetch_source(http: &reqwest::Client, s: Source, url: String, label: &str) -> Option<Quote> {
    let res: Result<f64> = async {
        let v: Value = http
            .get(url)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        s.parse(&v)
    }
    .await;
    match res {
        Ok(price) => Some(Quote { source: s.name(), price }),
        Err(e) => {
            log::warn!("{} {label}: {e:#}", s.name());
            None
        }
    }
}

/// Fetch quotes from all sources concurrently. Failures are logged and skipped.
pub async fn fetch_quotes(http: &reqwest::Client, fiat: Fiat) -> Vec<Quote> {
    let futs = ALL_SOURCES
        .iter()
        .filter(|&&s| s.supports(fiat))
        .map(|&s| {
            let url = s.url(fiat);
            let label = fiat.code().to_string();
            async move { fetch_source(http, s, url, &label).await }
        });
    let mut out = Vec::new();
    for f in futs {
        if let Some(q) = f.await {
            out.push(q);
        }
    }
    out
}

/// Fetch a single source's quote (used to cross-convert USD-only feeds on the EUR path).
pub async fn fetch_one(http: &reqwest::Client, s: Source, fiat: Fiat) -> Option<Quote> {
    fetch_source(http, s, s.url(fiat), fiat.code()).await
}

/// Fetch EUR-per-USD rates from every source with a direct EUR/USD fiat pair.
/// The pairs quote USD per EUR (~1.09), so each quote is inverted here and all
/// rates share one direction with PriceStr's published EUR-per-USD rate.
pub async fn fetch_fx_quotes(http: &reqwest::Client) -> Vec<Quote> {
    let futs = ALL_SOURCES
        .iter()
        .filter(|&&s| s.supports_fx())
        .map(|&s| {
            let url = s.fx_url().unwrap_or_default();
            async move {
                fetch_source(http, s, url, "EUR/USD").await.and_then(|q| {
                    if q.price > 0.5 && q.price < 5.0 {
                        Some(Quote { source: q.source, price: 1.0 / q.price })
                    } else {
                        None
                    }
                })
            }
        });
    let mut out = Vec::new();
    for f in futs {
        if let Some(q) = f.await {
            out.push(q);
        }
    }
    out
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// Robust aggregate: take the median, drop quotes deviating more than
/// `max_deviation` (fraction, e.g. 0.01 = 1%) from it, require at least
/// `min_agreeing` survivors and return the median of the survivors.
///
/// With at least 5 quotes and 3 agreeing, two wrong quotes cannot set the price.
pub fn aggregate(
    quotes: &[Quote],
    min_sources: usize,
    min_agreeing: usize,
    max_deviation: f64,
) -> Result<f64> {
    if quotes.len() < min_sources {
        bail!("only {} quotes, need {min_sources}", quotes.len());
    }
    let mut prices: Vec<f64> = quotes.iter().map(|q| q.price).collect();
    prices.sort_by(|a, b| a.total_cmp(b));
    let m = median(&prices);
    let mut kept: Vec<f64> = prices
        .into_iter()
        .filter(|p| ((p - m) / m).abs() <= max_deviation)
        .collect();
    if kept.len() < min_agreeing {
        bail!(
            "only {} of {} quotes within {:.2}% of median {m:.2}: {quotes:?}",
            kept.len(),
            quotes.len(),
            max_deviation * 100.0
        );
    }
    kept.sort_by(|a, b| a.total_cmp(b));
    Ok(median(&kept))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q(p: f64) -> Quote {
        Quote { source: "t", price: p }
    }

    #[test]
    fn aggregate_drops_outlier() {
        let quotes = [q(100_000.0), q(100_050.0), q(99_980.0), q(120_000.0)];
        let p = aggregate(&quotes, 4, 3, 0.01).unwrap();
        assert_eq!(p, 100_000.0);
    }

    #[test]
    fn aggregate_requires_quorum() {
        assert!(aggregate(&[q(1.0), q(1.0)], 5, 3, 0.01).is_err());
        // two of four agree, two wildly off -> not enough survivors
        let quotes = [q(100.0), q(100.0), q(150.0), q(50.0)];
        assert!(aggregate(&quotes, 4, 3, 0.01).is_err());
    }

    #[test]
    fn two_bad_feeds_cannot_set_the_price() {
        let honest = [q(60_000.0), q(60_100.0), q(59_950.0)];
        for bad in [[1.0, 1.0], [1e9, 1e9], [1.0, 1e9], [59_000.0, 59_000.0]] {
            let mut quotes = honest.to_vec();
            quotes.extend(bad.map(q));
            let p = aggregate(&quotes, 5, 3, 0.01).unwrap();
            assert!((59_950.0..=60_100.0).contains(&p), "{bad:?} moved price to {p}");
        }
    }

    #[test]
    fn five_feeds_are_required() {
        let four = [q(60_000.0), q(60_000.0), q(60_000.0), q(60_000.0)];
        assert!(aggregate(&four, 5, 3, 0.01).is_err());
    }

    #[test]
    fn three_bad_of_five_are_not_accepted_when_they_disagree() {
        let quotes = [q(60_000.0), q(60_000.0), q(1.0), q(1e9), q(5e8)];
        assert!(aggregate(&quotes, 5, 3, 0.01).is_err());
    }

    #[test]
    fn parse_sources() {
        let kraken = json!({"error": [], "result": {"XXBTZUSD": {"c": ["97123.4", "0.01"]}}});
        assert_eq!(Source::Kraken.parse(&kraken).unwrap(), 97123.4);
        assert!(Source::Kraken.parse(&json!({"error": ["EQuery:Unknown asset pair"]})).is_err());
        assert_eq!(Source::Bitstamp.parse(&json!({"last": "97000"})).unwrap(), 97000.0);
        assert_eq!(
            Source::Coinbase.parse(&json!({"data": {"amount": "96999.5"}})).unwrap(),
            96999.5
        );
        let bfx = json!([1, 2, 3, 4, 5, 6, 97001.0, 8, 9, 10]);
        assert_eq!(Source::Bitfinex.parse(&bfx).unwrap(), 97001.0);
        let dia = json!({"Symbol": "BTC", "Name": "Bitcoin", "Price": 97002.5, "Time": "2026-11-29T00:00:00.000Z", "Source": "diadata.org"});
        assert_eq!(Source::Dia.parse(&dia).unwrap(), 97002.5);
        assert!(Source::Dia.parse(&json!({"Symbol": "BTC"})).is_err());
        assert!(Source::Bitstamp.parse(&json!({"last": "-1"})).is_err());
    }

    #[test]
    fn dia_is_usd_only() {
        assert!(Source::Dia.supports(Fiat::Usd));
        assert!(!Source::Dia.supports(Fiat::Eur));
        assert!(Source::Kraken.supports(Fiat::Eur));
        assert_eq!(ALL_SOURCES.len(), 5);
    }

    #[test]
    fn fx_sources() {
        for s in [Source::Kraken, Source::Bitstamp, Source::Coinbase] {
            assert!(s.supports_fx() && s.fx_url().is_some());
        }
        // Bitfinex has no tEURUSD pair (API: "symbol: invalid"); DIA has no fiat feed.
        for s in [Source::Bitfinex, Source::Dia] {
            assert!(!s.supports_fx() && s.fx_url().is_none());
        }
        // Kraken's EUR/USD response parses like any ticker (first result entry)
        let eur = json!({"error": [], "result": {"ZEURZUSD": {"c": ["1.08", "0.001"]}}});
        assert_eq!(Source::Kraken.parse(&eur).unwrap(), 1.08);
    }
}
